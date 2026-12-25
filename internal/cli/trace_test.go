package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
)

// A key handed out once, on request, has no end; the trace says what it was.
func TestTraceHandouts(t *testing.T) {
	at := time.Now()
	for _, c := range []struct {
		e            audit.Entry
		summary, why string
	}{
		{audit.Entry{Time: at, Event: "access", Actor: "human", Via: "aws", Tokens: []string{"AWS_SECRET_ACCESS_KEY"}, Command: "temporary key for AWS profile default", Parent: "terraform[42]"},
			"An AWS tool got a temporary key for the profile default", "never the key itself. It was asked by terraform."},
		{audit.Entry{Time: at, Event: "access", Actor: "human", Via: "git", Tokens: []string{"GITHUB_TOKEN"}, Command: "git -> github.com"},
			"git got GITHUB_TOKEN for github.com", "credential helper"},
		{audit.Entry{Time: at, Event: "access", Actor: "claude-code", Via: "kube", Tokens: []string{"KUBE_TOKEN"}, Command: "kubectl -> https://k8s.example.com:6443"},
			"kubectl got KUBE_TOKEN for the cluster at https://k8s.example.com:6443", "signs kubectl in"},
	} {
		out := buildTrace(c.e, []audit.Entry{c.e})
		if out.Summary != c.summary || !strings.Contains(out.Why, c.why) || strings.Contains(out.Summary+out.Why, "end isn't") {
			t.Errorf("%s: %q / %q", c.e.Via, out.Summary, out.Why)
		}
	}
}
