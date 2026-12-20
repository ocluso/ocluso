// Package decoy makes fake keys that look real, records where ocluso put
// them, and recognises them again by their hash. Nothing legitimate ever uses
// a decoy, so any use of one is worth telling the user about. It detects; it
// doesn't prevent.
//
// A decoy has the exact shape of one provider's keys, checksum included, and
// is random each time, so two laptops never share one. It works nowhere: it
// was never issued, and the provider rejects it.
package decoy

import (
	"crypto/rand"
	"errors"
	"hash/crc32"
	"io"
	"regexp"
	"strings"
)

// Value is one variable of a decoy and its fake value.
type Value struct {
	Name  string `json:"name"`
	Value string `json:"-"`
	Kind  string `json:"kind"` // the provider: one of Kinds
}

// Kinds are the providers ocluso makes decoys for.
var Kinds = []string{"stripe", "github", "aws", "anthropic", "openai"}

const (
	alnum   = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" // also GitHub's base62, in its order
	urlSafe = alnum + "_-"
	base32  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	base64  = alnum + "+/"
)

// Generate makes a decoy of one kind. rnd is crypto/rand unless a test gives
// another source. AWS gives two values: the key id and its secret.
func Generate(kind string, rnd io.Reader) ([]Value, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	s := func(chars string, n int) (string, error) { return random(rnd, chars, n) }
	var out []Value
	add := func(name, kind string, parts ...string) {
		out = append(out, Value{Name: name, Kind: kind, Value: strings.Join(parts, "")})
	}
	switch kind {
	case "github":
		body, err := s(alnum, 30)
		if err != nil {
			return nil, err
		}
		add("GITHUB_TOKEN", kind, "ghp_", body, GitHubChecksum(body))
	case "aws":
		id, err := s(base32, 16)
		if err != nil {
			return nil, err
		}
		secret, err := s(base64, 40)
		if err != nil {
			return nil, err
		}
		add("AWS_ACCESS_KEY_ID", kind, "AKIA", id)
		add("AWS_SECRET_ACCESS_KEY", kind, secret)
	case "stripe":
		body, err := s(alnum, 97)
		if err != nil {
			return nil, err
		}
		add("STRIPE_SECRET_KEY", kind, "sk_live_51", body)
	case "anthropic":
		body, err := s(urlSafe, 93)
		if err != nil {
			return nil, err
		}
		add("ANTHROPIC_API_KEY", kind, "sk-ant-api03-", body, "AA")
	case "openai":
		a, err := s(urlSafe, 74)
		if err != nil {
			return nil, err
		}
		b, err := s(urlSafe, 74)
		if err != nil {
			return nil, err
		}
		add("OPENAI_API_KEY", kind, "sk-proj-", a, "T3BlbkFJ", b)
	default:
		return nil, errors.New("no decoys for " + kind)
	}
	return out, nil
}

// random picks n characters of chars without bias.
func random(rnd io.Reader, chars string, n int) (string, error) {
	limit := 256 - 256%len(chars)
	out := make([]byte, 0, n)
	buf := make([]byte, n*2)
	for len(out) < n {
		if _, err := io.ReadFull(rnd, buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) < limit && len(out) < n {
				out = append(out, chars[int(b)%len(chars)])
			}
		}
	}
	return string(out), nil
}

// GitHubChecksum is the last six characters of a GitHub token: the CRC-32 of
// its 30 random characters in base62, padded with zeros.
func GitHubChecksum(body string) string {
	c := crc32.ChecksumIEEE([]byte(body))
	var b [6]byte
	for i := 5; i >= 0; i-- {
		b[i] = alnum[c%62]
		c /= 62
	}
	return string(b[:])
}

var formats = map[string]*regexp.Regexp{
	"GITHUB_TOKEN":          regexp.MustCompile(`^ghp_[A-Za-z0-9]{36}$`),
	"AWS_ACCESS_KEY_ID":     regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`),
	"AWS_SECRET_ACCESS_KEY": regexp.MustCompile(`^[A-Za-z0-9+/]{40}$`),
	"STRIPE_SECRET_KEY":     regexp.MustCompile(`^sk_live_[A-Za-z0-9]{24,247}$`),
	"ANTHROPIC_API_KEY":     regexp.MustCompile(`^sk-ant-api03-[A-Za-z0-9_-]{93}AA$`),
	"OPENAI_API_KEY":        regexp.MustCompile(`^sk-proj-[A-Za-z0-9_-]{74}T3BlbkFJ[A-Za-z0-9_-]{74}$`),
}

// Valid reports whether v passes the provider's own format check for the
// variable name: its shape, and GitHub's checksum.
func Valid(name, v string) bool {
	re := formats[name]
	if re == nil || !re.MatchString(v) {
		return false
	}
	if name == "GITHUB_TOKEN" {
		return GitHubChecksum(v[4:34]) == v[34:]
	}
	return true
}

// Label is what a decoy looks like to people: the name of its provider's keys.
func Label(kind string) string {
	return map[string]string{"github": "GitHub token", "aws": "AWS access key", "stripe": "Stripe live key",
		"anthropic": "Anthropic key", "openai": "OpenAI key"}[kind]
}
