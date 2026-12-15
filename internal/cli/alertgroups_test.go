package cli

import (
	"testing"

	"github.com/DeeAjayi/ocluso/internal/alerts"
)

// What the user allowed for a company covers its services, for that program
// with that key, and never a name a customer picked there.
func TestAllowedHost(t *testing.T) {
	s := &alerts.State{}
	s.Allow(alerts.Allow{ID: "1", Token: "GITHUB_TOKEN", Program: "tofu", Owner: "aws", Label: "AWS"})
	for _, x := range []struct {
		token, program, host string
		want                 bool
	}{
		{"GITHUB_TOKEN", "tofu", "sns.us-east-1.amazonaws.com", true},
		{"GITHUB_TOKEN", "tofu", "sts.amazonaws.com", true},
		{"GITHUB_TOKEN", "tofu", "attacker-bucket.s3.us-east-1.amazonaws.com", false},
		{"GITHUB_TOKEN", "tofu", "x.execute-api.us-east-1.amazonaws.com", false},
		{"GITHUB_TOKEN", "tofu", "oauth2.googleapis.com", false},
		{"GITHUB_TOKEN", "curl", "sns.us-east-1.amazonaws.com", false},
		{"STRIPE_KEY", "tofu", "sns.us-east-1.amazonaws.com", false},
		{"GITHUB_TOKEN", "", "sns.us-east-1.amazonaws.com", false},
		{"GITHUB_TOKEN", "tofu", "sns.us-east-1.amazonaws.com.evil.example", false},
	} {
		if got := allowedHost(s, x.token, x.program, x.host); got != x.want {
			t.Errorf("%+v: got %v", x, got)
		}
	}
}
