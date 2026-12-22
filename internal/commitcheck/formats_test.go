package commitcheck

import (
	"strings"
	"testing"

	"github.com/DeeAjayi/ocluso/internal/keyformat"
)

// A company's own format counts like one ocluso knows.
func TestCompanyFormat(t *testing.T) {
	keyformat.Use([]keyformat.Format{
		{ID: "acme-deploy", Description: "Acme deploy token", Regex: `acme_dep_[A-Za-z0-9]{32}`, Source: keyformat.Company, From: "policy.json"},
		{ID: "acme-any", Name: "Acme key", Regex: `(?i)acmekey-[a-z0-9]{24}`, Source: keyformat.Yours, From: "rules.toml"},
	})
	t.Cleanup(func() { keyformat.Use(nil) })
	key := "acme_dep_" + "Q7xk2Lm9Pz4Rt8Vw1Ny6Bc3Hd5Jf0GsW"
	diff := "diff --git a/deploy.sh b/deploy.sh\n+++ b/deploy.sh\n@@ -0,0 +1,2 @@\n+export TOKEN=" + key + "\n+echo hi\n"
	sc, err := NewFinder(nil).ReadDiff(strings.NewReader(diff), nil)
	hits := sc.Hits
	if err != nil || len(hits) != 1 || hits[0].Kind != "Acme deploy token" || hits[0].Line != 1 {
		t.Fatalf("%v %+v", err, hits)
	}
	f := NewFinder(nil)
	if got := f.Mask("curl -H 'X-Token: " + key + "'"); got != "curl -H 'X-Token: [REDACTED]'" {
		t.Errorf("mask: %q", got)
	}
	// In any case, under each way of writing it.
	for _, k := range []string{"ACMEKEY-", "acmeKey-", "AcmeKey-"} {
		if _, kinds := f.Found([]byte("x " + k + "4fj28dk3mz9qp1xw7ruv5tcy")); len(kinds) != 1 || kinds[0] != "Acme key" {
			t.Errorf("%s: %q", k, kinds)
		}
	}
	// Not a key: a placeholder, and the fixed text alone.
	for _, s := range []string{"acme_dep_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAM", "acme_dep_ is the prefix"} {
		if _, kinds := f.Found([]byte(s)); len(kinds) != 0 {
			t.Errorf("%q: %q", s, kinds)
		}
	}
	// A format ocluso knows comes first.
	keyformat.Use([]keyformat.Format{{ID: "gh", Description: "Our GitHub", Regex: `gh` + `p_[A-Za-z0-9]{36}`, Source: keyformat.Company}})
	gh := "gh" + "p_" + "Q7xk2Lm9Pz4Rt8Vw1Ny6Bc3Hd5Jf0GsWa1b2"
	if _, kinds := NewFinder(nil).Found([]byte(gh)); len(kinds) != 1 || kinds[0] != "GitHub token" {
		t.Errorf("both: %q", kinds)
	}
	if !strings.Contains(strings.Join(Kinds(), ","), "GitHub token") || strings.Contains(strings.Join(Kinds(), ","), "Our GitHub") {
		t.Errorf("kinds: %q", Kinds())
	}
}
