package detectcompare

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/decoy"
)

// A kind makes one made-up value. Keys have a real provider's format but work
// nowhere; decoys are things in the same files that are not keys.
type kind struct {
	what  string // what it is, as the table shows it
	decoy bool
	make  func(r *rand.Rand) string
	fixed string // a prefix that may hold a placeholder word, as sk_test_ does
}

// Letters and digits without vowels, x or 1: a random value then never holds
// a word that ocluso or Gitleaks takes for a placeholder ("test", "fake",
// "example", "xxxx", "123456"). Real keys have them by chance; this corpus
// must not depend on its seed's luck.
const (
	upper  = "BCDFGHJKLMNPQRSTVWYZ"
	lower  = "bcdfghjklmnpqrstvwyz"
	digits = "023456789"
	alnum  = upper + lower + digits
	hexa   = "0123456789abcdef"
	b64    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

// placeholderWords are what ocluso's commit-check takes for a typed
// placeholder. A value with one of them in it is made again.
var placeholderWords = []string{"example", "placeholder", "changeme", "dummy", "fake", "your", "sample", "xxxx", "test", "redacted", "123456", "abcdef", "qwerty"}

func pick(r *rand.Rand, chars string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.IntN(len(chars))]
	}
	return string(b)
}

// mixed is n characters of alnum with upper and lower case letters and a
// digit in it, as generated keys have.
func mixed(r *rand.Rand, n int) string {
	return mixedOf(r, alnum, n)
}

func mixedOf(r *rand.Rand, chars string, n int) string {
	b := []byte(pick(r, chars, n))
	b[1], b[2] = upper[r.IntN(len(upper))], lower[r.IntN(len(lower))]
	if n > 6 && strings.ContainsAny(chars, digits) {
		b[n/2] = digits[r.IntN(len(digits))]
	}
	return string(b)
}

func letters(r *rand.Rand, n int) string { return mixedOf(r, upper+lower, n) }

func randomBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.UintN(256))
	}
	return b
}

// lines breaks base64 text into lines of n, as PEM files have.
func lines(s string, n int) string {
	var out []string
	for len(s) > n {
		out, s = append(out, s[:n]), s[n:]
	}
	return strings.Join(append(out, s), "\n")
}

func pem(label, start string, r *rand.Rand, size, width int) string {
	body := start + base64.StdEncoding.EncodeToString(randomBytes(r, size))[len(start):]
	return "-----BEGIN " + label + "-----\n" + lines(body, width) + "\n-----END " + label + "-----"
}

func password(r *rand.Rand) string {
	const sym = "!%*-_."
	b := []byte(pick(r, alnum+sym, 20))
	b[0], b[5], b[9], b[14] = upper[r.IntN(len(upper))], lower[r.IntN(len(lower))], digits[r.IntN(len(digits))], sym[r.IntN(len(sym))]
	return string(b)
}

func uuid(r *rand.Rand) string {
	h := hex.EncodeToString(randomBytes(r, 16))
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:]
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

var kinds = map[string]kind{
	// Code and hosting. A GitHub token carries its own checksum.
	"github-classic": {what: "GitHub token (classic)", make: func(r *rand.Rand) string {
		body := mixed(r, 30)
		return "ghp_" + body + decoy.GitHubChecksum(body)
	}},
	"github-fine-grained": {what: "GitHub token (fine-grained)", make: func(r *rand.Rand) string {
		return "github_pat_11" + mixed(r, 20) + "_" + mixed(r, 59)
	}},
	"gitlab-pat": {what: "GitLab token", make: func(r *rand.Rand) string { return "glpat-" + mixed(r, 20) }},
	"npm":        {what: "npm token", make: func(r *rand.Rand) string { return "npm_" + mixed(r, 36) }},
	// Cloud
	"aws-access-key": {what: "AWS access key ID", make: func(r *rand.Rand) string {
		return "AKIA" + pick(r, "BCDFGHJKLMNPQRSTVWYZ234567", 16)
	}},
	"aws-secret-key": {what: "AWS secret access key", make: func(r *rand.Rand) string {
		b := []byte(mixed(r, 40))
		b[7], b[23] = '/', '+'
		return string(b)
	}},
	"databricks": {what: "Databricks token", make: func(r *rand.Rand) string { return "dapi" + pick(r, hexa, 32) }},
	"vault":      {what: "Vault token", make: func(r *rand.Rand) string { return "hvs.CAESI" + mixed(r, 87) }},
	// AI
	"openai-project": {what: "OpenAI key", make: func(r *rand.Rand) string {
		return "sk-proj-" + mixed(r, 74) + "T3BlbkFJ" + mixed(r, 74)
	}},
	"anthropic": {what: "Anthropic key", make: func(r *rand.Rand) string {
		return "sk-ant-api03-" + mixedOf(r, alnum+"-_", 93) + "AA"
	}},
	"groq":        {what: "Groq key", make: func(r *rand.Rand) string { return "gsk_" + mixed(r, 52) }},
	"huggingface": {what: "Hugging Face token", make: func(r *rand.Rand) string { return "hf_" + letters(r, 34) }},
	"gemini":      {what: "Gemini key", make: func(r *rand.Rand) string { return "AIza" + mixedOf(r, alnum+"-_", 35) }},
	// Work apps and payments
	"stripe-test-secret": {what: "Stripe secret key (test mode)", make: func(r *rand.Rand) string {
		return "sk_test_51" + mixed(r, 97)
	}, fixed: "sk_test_"},
	"slack-bot": {what: "Slack bot token", make: func(r *rand.Rand) string {
		return "xoxb-" + pick(r, digits, 12) + "-" + pick(r, digits, 13) + "-" + mixed(r, 24)
	}},
	"slack-webhook": {what: "Slack webhook", make: func(r *rand.Rand) string {
		return "https://hooks.slack.com/services/T" + pick(r, upper+digits, 10) + "/B" + pick(r, upper+digits, 10) + "/" + mixed(r, 24)
	}},
	"sendgrid": {what: "SendGrid key", make: func(r *rand.Rand) string {
		return "SG." + mixedOf(r, alnum+"-_", 22) + "." + mixedOf(r, alnum+"-_", 43)
	}},
	// Private keys
	"rsa-private-key": {what: "private key (PEM)", make: func(r *rand.Rand) string {
		return pem("RSA PRIVATE KEY", "MIIEowIBAAKCAQEA", r, 1190, 64)
	}},
	"openssh-private-key": {what: "private key (OpenSSH)", make: func(r *rand.Rand) string {
		return pem("OPENSSH PRIVATE KEY", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW", r, 300, 70)
	}},
	"private-key-escaped": {what: "private key (one line, \\n written out)", make: func(r *rand.Rand) string {
		return strings.ReplaceAll(pem("PRIVATE KEY", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", r, 1190, 64), "\n", `\n`) + `\n`
	}},
	"ec-private-key-base64": {what: "private key (base64 in a kubeconfig)", make: func(r *rand.Rand) string {
		return base64.StdEncoding.EncodeToString([]byte(pem("EC PRIVATE KEY", "MHcCAQEEI", r, 121, 64) + "\n"))
	}},
	// No format of their own: only the name or the command around them says what they are.
	"k8s-sa-token": {what: "Kubernetes service account token", make: func(r *rand.Rand) string {
		head := b64url(`{"alg":"RS256","kid":"` + mixed(r, 43) + `"}`)
		body := b64url(`{"iss":"kubernetes/serviceaccount","kubernetes.io/serviceaccount/namespace":"ci","kubernetes.io/serviceaccount/service-account.name":"deployer","sub":"system:serviceaccount:ci:deployer"}`)
		return head + "." + body + "." + base64.RawURLEncoding.EncodeToString(randomBytes(r, 256))
	}},
	"password":     {what: "password", make: password},
	"url-password": {what: "password in an address", make: func(r *rand.Rand) string { return mixed(r, 20) }},
	"password-base64": {what: "password (base64, in a Kubernetes Secret)", make: func(r *rand.Rand) string {
		return base64.StdEncoding.EncodeToString([]byte(password(r)))
	}},
	"opaque-token": {what: "token with no known format", make: func(r *rand.Rand) string { return mixed(r, 40) }},
	"hex32":        {what: "secret of 32 hex characters", make: func(r *rand.Rand) string { return pick(r, hexa, 32) }},
	"hex64":        {what: "secret of 64 hex characters", make: func(r *rand.Rand) string { return pick(r, hexa, 64) }},

	// Decoys: not keys.
	"text":       {what: "", decoy: true}, // the template gives the text
	"uuid":       {what: "UUID", decoy: true, make: uuid},
	"git-sha":    {what: "git commit id", decoy: true, make: func(r *rand.Rand) string { return pick(r, hexa, 40) }},
	"sha256-hex": {what: "SHA-256 checksum", decoy: true, make: func(r *rand.Rand) string { return pick(r, hexa, 64) }},
	"sha512-integrity": {what: "npm integrity hash", decoy: true, make: func(r *rand.Rand) string {
		return "sha512-" + base64.StdEncoding.EncodeToString(randomBytes(r, 64))
	}},
	"stripe-publishable": {what: "Stripe publishable key (public)", decoy: true, make: func(r *rand.Rand) string {
		return "pk_test_51" + mixed(r, 97)
	}},
	"firebase-api-key": {what: "Firebase web apiKey", decoy: true, make: func(r *rand.Rand) string {
		return "AIza" + mixedOf(r, alnum+"-_", 35)
	}},
	"ssh-public-key": {what: "SSH public key", decoy: true, make: func(r *rand.Rand) string {
		return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + base64.StdEncoding.EncodeToString(randomBytes(r, 32))[:43]
	}},
	"public-key-pem": {what: "public key (PEM)", decoy: true, make: func(r *rand.Rand) string {
		return pem("PUBLIC KEY", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA", r, 294, 64)
	}},
	"cert-base64": {what: "certificate (base64)", decoy: true, make: func(r *rand.Rand) string {
		return base64.StdEncoding.EncodeToString([]byte(pem("CERTIFICATE", "MIIC/jCCAeagAwIBAgIBADANBgkqhkiG9w0BAQsFADAV", r, 770, 64) + "\n"))
	}},
	"png-base64": {what: "picture (base64)", decoy: true, make: func(r *rand.Rand) string {
		return "iVBORw0KGgoAAAANSUhEUgAA" + base64.StdEncoding.EncodeToString(randomBytes(r, 2400))
	}},
}

// value makes a value of kind k that has no placeholder word in it.
func (k kind) value(r *rand.Rand) (string, error) {
	for range 1000 {
		v := k.make(r)
		if !k.decoy && hasPlaceholderWord(strings.TrimPrefix(v, k.fixed)) {
			continue
		}
		return v, nil
	}
	return "", fmt.Errorf("could not make a %s without a placeholder word in it", k.what)
}

func hasPlaceholderWord(v string) bool {
	l := strings.ToLower(v)
	for _, w := range placeholderWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}
