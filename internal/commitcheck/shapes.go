package commitcheck

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

// shape is a provider's key format. Only formats that are unmistakable are
// listed: a check that cries wolf gets switched off.
type shape struct {
	kind   string
	prefix string         // where to start looking
	re     *regexp.Regexp // the whole key, from the prefix; group 1 (if any) is the key itself
	mixed  bool           // real ones always hold both upper and lower case letters
	near   *regexp.Regexp // the line must also match this
	// word: the prefix starts a word, so client_secret_key is not secret_key.
	word bool
	// check, if set, must accept the whole match: what a key encodes.
	check func([]byte) bool
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

const awsSecret = "AWS secret key"

// The base64 of a private key block, as kubeconfig's client-key-data and a
// Kubernetes Secret's tls.key hold it.
const pemBase64 = "private key (base64)"

const k8sToken = "Kubernetes service account token"

// pgpKey is what gpg --export-secret-keys --armor writes. Its public key and
// its signatures look alike, and are no secret.
const pgpKey = "PGP private key"

// shapes are made on first use, so that other commands start without them.
var shapes = sync.OnceValue(func() []shape {
	var out []shape
	add := func(kind string, mixed bool, rest string, prefixes ...string) {
		for _, p := range prefixes {
			out = append(out, shape{kind: kind, prefix: p, mixed: mixed, re: regexp.MustCompile(`^(?:` + regexp.QuoteMeta(p) + rest + `)`)})
		}
	}
	// Code and hosting
	add("GitHub token", true, `[A-Za-z0-9]{36,255}`, "ghp_", "gho_", "ghu_", "ghs_", "ghr_")
	// Those of GitHub Apps are ghs_APPID_JWT since 2026:
	// https://github.blog/changelog/2026-05-15-github-app-installation-tokens-per-request-override-header
	add("GitHub token", true, `[A-Za-z0-9_]{0,40}eyJ[A-Za-z0-9_-]{10,400}\.eyJ[A-Za-z0-9_-]{10,900}\.[A-Za-z0-9_-]{40,700}`, "ghs_")
	add("GitHub token", true, `[A-Za-z0-9]{22}_[A-Za-z0-9]{59}`, "github_pat_")
	add("GitLab token", true, `[A-Za-z0-9_-]{20,300}(?:\.[0-9a-z]{2}\.[0-9a-z]{9})?`, "glpat-", "gldt-", "glrt-")
	add("npm token", true, `[A-Za-z0-9]{36}`, "npm_")
	add("PyPI token", true, `[A-Za-z0-9_-]{50,300}`, "pypi-AgEIcHlwaS5vcmc")
	add("DigitalOcean token", false, `[0-9a-f]{64}`, "dop_v1_", "doo_v1_", "dor_v1_")
	add("Supabase token", false, `[0-9a-f]{40}`, "sbp_")
	add("Pulumi token", false, `[0-9a-f]{40}`, "pul-")
	add("Buildkite token", false, `[0-9a-f]{40}`, "bkua_")
	// AI
	add("Anthropic key", true, `(?:api|admin|oat|ort)[0-9]{2}-[A-Za-z0-9_-]{80,200}`, "sk-ant-")
	add("OpenAI key", true, `[A-Za-z0-9_-]{40,200}`, "sk-proj-", "sk-svcacct-", "sk-admin-")
	add("OpenAI key", true, `[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}`, "sk-")
	add("OpenRouter key", false, `[0-9a-f]{64}`, "sk-or-v1-")
	add("Groq key", true, `[A-Za-z0-9]{52}`, "gsk_")
	add("xAI key", true, `[A-Za-z0-9]{80}`, "xai-")
	add("Perplexity key", true, `[A-Za-z0-9]{48}`, "pplx-")
	add("Replicate token", true, `[A-Za-z0-9]{37}`, "r8_")
	add("Hugging Face token", true, `[A-Za-z0-9]{34}`, "hf_")
	// Cloud
	add("AWS access key", false, `[A-Z2-7]{16}`, "AKIA")
	// The quotes may be written out, as in a notebook's JSON: \"
	const awsRest = `\\?["']?\s{0,20}(?::|=>?)\s{0,20}\\?["']?([A-Za-z0-9/+]{40})`
	add(awsSecret, true, awsRest, "aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", "SecretAccessKey", "secretAccessKey", "aws_secret_key", "AWS_SECRET_KEY")
	// Terraform's AWS provider and S3 backend call it secret_key.
	out = append(out, shape{kind: awsSecret, prefix: "secret_key", mixed: true, word: true, re: regexp.MustCompile(`^secret_key` + awsRest)})
	add("Google OAuth secret", true, `[A-Za-z0-9_-]{28}`, "GOCSPX-")
	add("Databricks token", false, `[0-9a-f]{32}(?:-[0-9])?`, "dapi")
	add("Vault token", true, `[A-Za-z0-9_-]{90,200}`, "hvs.")
	add("Grafana token", true, `[A-Za-z0-9]{32}_[0-9a-fA-F]{8}`, "glsa_")
	// Work apps and payments
	add("Slack token", true, `[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9-]{20,80}`, "xoxb-", "xoxp-")
	add("Slack app token", false, `[0-9]-[A-Z0-9]{8,14}-[0-9]{10,14}-[0-9a-f]{64}`, "xapp-")
	add("Slack webhook", true, `T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24}`, "hooks.slack.com/services/")
	add("Stripe live key", true, `[A-Za-z0-9]{24,200}`, "sk_live_", "rk_live_")
	// Test mode keys are long since 2019. Stripe's docs show an old, short one
	// (24 characters), copied into many tutorials: TestNotKeys has it.
	add("Stripe test key", true, `[A-Za-z0-9]{60,200}`, "sk_test_", "rk_test_")
	add("Shopify token", false, `[0-9a-fA-F]{32}`, "shpat_", "shpca_", "shppa_", "shpss_")
	add("SendGrid key", true, `[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`, "SG.")
	add("Linear key", true, `[A-Za-z0-9]{40}`, "lin_api_")
	add("Notion token", true, `[0-9]{11}[A-Za-z0-9]{35}`, "ntn_")
	add("Figma token", true, `[A-Za-z0-9_-]{40,60}`, "figd_")
	add("Postman key", false, `[0-9a-f]{24}-[0-9a-f]{34}`, "PMAK-")
	add("Sentry token", false, `[0-9a-f]{64}`, "sntryu_")
	// Keys to other secrets
	add("1Password service account", true, `[A-Za-z0-9_+/=-]{250,}`, "ops_eyJ")
	add("age secret key", false, `[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}`, "AGE-SECRET-KEY-1")
	// On one line, as in a Google service account file.
	add("private key", true, pemGap+`([A-Za-z0-9+/=\\]{60,400})`, "-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----", "-----BEGIN DSA PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----")
	add(pgpKey, true, pemGap+`([A-Za-z0-9+/=\\]{60,400})`, "-----BEGIN PGP PRIVATE KEY BLOCK-----")
	// "-----BEGIN" in base64. What follows says whether it is a private key.
	out = append(out, shape{kind: pemBase64, prefix: "LS0tLS1CRUdJTi", mixed: true, re: regexp.MustCompile(`^LS0tLS1CRUdJTi[A-Za-z0-9+/]{100,1000}`), check: privateKeyBase64})
	// A JWT that Kubernetes signed for a service account. Other JWTs are
	// mostly short-lived, or examples.
	out = append(out, shape{kind: k8sToken, prefix: "eyJ", re: regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{10,300}\.eyJ[A-Za-z0-9_-]{40,1000}[A-Za-z0-9_-]{0,500}\.[A-Za-z0-9_-]{40,700}`), check: kubernetesToken})
	// The same format is a public identifier in every Firebase web app.
	out = append(out, shape{kind: "Gemini key", prefix: "AIza", mixed: true, re: regexp.MustCompile(`^AIza[A-Za-z0-9_-]{35}`),
		near: regexp.MustCompile(`(?i)gemini|genai|generativelanguage|google_api_key`)})
	return out
})

// pemGap is what can stand between the lines of a private key: real or written
// line breaks, quotes, line numbers, an indent, diff or comment marks.
const pemGap = "(?:\\\\{1,4}[rnt]|[\\s\"'`+>#*|:│→,.-]|//|[0-9]{1,6}(?:[\\s:|│→).-]|\\\\{1,4}t))*"

var pemMore = regexp.MustCompile(`^` + pemGap + `[A-Za-z0-9+/]{4,}={0,2}`)

// pemEnd is what can follow on a line of a private key in source code.
const pemEnd = `(?:\\r)?(?:\\n)?["'` + "`" + `]?\s*[+.,;)\\]*\s*$`

// maxShape is the most text, from the prefix on, that a shape needs to see.
const maxShape = 2100

// match returns the span of the key in b, which starts with the prefix.
func (s *shape) match(b []byte) (start, end int, ok bool) {
	m := s.re.FindSubmatchIndex(b[:min(len(b), maxShape)])
	if m == nil {
		return 0, 0, false
	}
	start, end = len(s.prefix), m[1]
	if len(m) > 2 {
		start, end = m[2], m[3]
	}
	// A longer word is something else.
	more := alnum + "_"
	switch s.kind {
	case "private key", pgpKey:
		more = ""
	case awsSecret:
		more += "/+="
	case pemBase64:
		more = "" // the rest of it is taken below
	case k8sToken:
		more += "-."
	}
	if end < len(b) && strings.IndexByte(more, b[end]) >= 0 {
		return 0, 0, false
	}
	if s.check != nil && !s.check(b[:m[1]]) {
		return 0, 0, false
	}
	// What a key encodes was checked instead: random text this long may hold a word.
	if s.check == nil && placeholder(string(b[start:end]), s.mixed) {
		return 0, 0, false
	}
	if s.kind == pemBase64 { // all of it: an RSA key is longer than a shape may look
		for end < len(b) && strings.IndexByte(alnum+"+/=", b[end]) >= 0 {
			end++
		}
	}
	if len(m) <= 2 {
		start = 0
	}
	if s.kind == "private key" || s.kind == pgpKey { // all of it, not only the first line
		for n := 0; n < 400; n++ {
			x := pemMore.FindIndex(b[end:min(len(b), end+400)])
			if x == nil {
				break
			}
			if i := strings.Index(string(b[end:end+x[1]]), "-----END"); i >= 0 {
				break
			}
			end += x[1]
		}
	}
	return start, end, true
}

var fakeWords = func() []string {
	var out []string
	for _, w := range []string{"example", "placeholder", "changeme", "dummy", "fake", "your", "sample", "xxxx", "test", "redacted", "123456", "abcdef", "qwerty"} {
		out = append(out, w, strings.ToUpper(w), strings.ToUpper(w[:1])+w[1:])
	}
	return out
}()

// placeholder reports whether the body of a key was typed by a person rather
// than generated: it has a word in it, little variety, or one letter case.
func placeholder(body string, mixed bool) bool {
	for _, w := range fakeWords {
		if strings.Contains(body, w) {
			return true
		}
	}
	seen := map[rune]bool{}
	for _, r := range body {
		seen[r] = true
	}
	few := 9
	if len(body) < 24 {
		few = 7
	}
	return len(seen) < few || mixed && (body == strings.ToLower(body) || body == strings.ToUpper(body))
}

// A private key in its usual form: a header, then lines of base64. It may
// start after NAME=" and each line may be a quoted string of its own.
var (
	pemHeader = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----` + pemEnd)
	pgpHeader = regexp.MustCompile(`-----BEGIN PGP PRIVATE KEY BLOCK-----` + pemEnd)
	// Between the header and the key: an empty line, and maybe lines such as
	// "Comment: my laptop".
	pgpArmor = regexp.MustCompile(`^` + pemGap + `(?:[A-Za-z][A-Za-z-]{1,30}: [^\r\n]*)?\s*$`)
	pemBody  = regexp.MustCompile(`^` + pemGap + `([A-Za-z0-9+/]{60,76}={0,2})` + pemEnd)
	// Throwaway keys for tests are committed on purpose all the time.
	testPath = regexp.MustCompile(`(?i)(?:^|[/_.-])(?:tests?|testdata|fixtures?|examples?|mocks?|specs?|e2e|samples?|docs?)(?:[/_.-]|$)`)
)

// privateKeyBase64 reports whether b, base64, is a private key block that is
// not encrypted.
func privateKeyBase64(b []byte) bool {
	d, err := base64.StdEncoding.DecodeString(string(b[:min(len(b), 400)/4*4]))
	lines := bytes.SplitN(d, []byte("\n"), 3)
	if err != nil || len(lines) < 3 || !pemLine.Match(bytes.TrimSuffix(lines[0], []byte("\r"))) {
		return false
	}
	body := bytes.TrimSuffix(lines[1], []byte("\r"))
	return len(body) >= 40 && !placeholder(string(body), true)
}

var pemLine = regexp.MustCompile(`^-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----$`)

// kubernetesToken reports whether the JWT b was made by Kubernetes for a
// service account.
func kubernetesToken(b []byte) bool {
	p := bytes.Split(b, []byte("."))
	if len(p) != 3 {
		return false
	}
	d, err := base64.RawURLEncoding.DecodeString(string(p[1]))
	if err != nil {
		return false
	}
	var c struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
	}
	if json.Unmarshal(d, &c) != nil {
		return false
	}
	return c.Iss == "kubernetes/serviceaccount" || strings.HasPrefix(c.Sub, "system:serviceaccount:") && bytes.Contains(d, []byte(`"kubernetes.io`))
}
