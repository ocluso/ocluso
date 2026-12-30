package cli

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestNeedsNoKey(t *testing.T) {
	for line, want := range map[string]bool{
		"deploy --help":                          true,
		"deploy prod --help":                     true,
		"deploy --dir=x --help":                  true,
		"deploy --title --help":                  false,
		"kubectl exec pod -- ls --help":          false,
		"psql -h":                                true,
		"psql -h db.example":                     false,
		"deploy --version":                       true,
		"helm upgrade web --version 1.2":         false,
		"deploy completion zsh":                  true,
		"deploy completion":                      true,
		"deploy completion prod":                 false,
		"deploy":                                 false,
		"deploy version":                         false,
		"tofu -version":                          true,
		"tofu fmt -check":                        true,
		"tofu -chdir=infra validate":             true,
		"tofu plan -help":                        true,
		"tofu plan":                              false,
		"tofu -chdir=infra":                      false,
		"gh":                                     true,
		"gh version":                             true,
		"gh config get editor":                   true,
		"gh pr list":                             false,
		"gh issue create --title --help":         false,
		"gh issue create -t x -h":                false,
		"git status":                             true,
		"git -C x log":                           true,
		"git push":                               false,
		"git pushall":                            false, // an alias
		"kubectl config get-contexts":            true,
		"kubectl get pods":                       false,
		"aws sso login --profile work":           true,
		"aws s3 rm s3://b/k":                     false,
		"aws configure export-credentials":       false,
		"vault login":                            true,
		"bao login":                              true,
		"vault kv get x":                         false,
		"gcloud auth login":                      true,
		"gcloud auth print-access-token":         false,
		"ksm profile init":                       true,
		"lpass login me@example.com":             true,
		"op signin --account acme.1password.com": true,
	} {
		w := strings.Fields(line)
		if got := needsNoKey(w[0], w[1:]); got != want {
			t.Errorf("%s: %v", line, got)
		}
	}
}

func TestWithheld(t *testing.T) {
	a := &App{}
	for _, c := range []struct {
		what string
		err  error
		want bool
	}{
		{"a rule or a setting refuses", notApproved{msg: "no"}, true},
		{"nobody said yes", notApproved{msg: "no", unanswered: true}, false},
		{"a tool the holder can't serve", fmt.Errorf("x: %w", withheldErr{errors.New("no")}), true},
		{"anything else", errors.New("the keychain is locked"), false},
	} {
		if got := a.withheld(c.err); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}
