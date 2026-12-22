package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The aws and kubectl packs: rules can say "agents may read but not change",
// and ocluso's own rules for AWS keys and Kubernetes logins hold only for the
// keys they were asked for.
func TestRulesAWSKubectlPacks(t *testing.T) {
	x := newRulesBox(t)
	for _, p := range []string{"aws", "kubectl"} {
		os.WriteFile(filepath.Join(x.sandbox.fakebin, p), []byte("#!/bin/sh\n[ -n \"$API_KEY$AWS_TEST\" ] && echo \"GOT $*\"\nexit 0\n"), 0o755)
	}
	out, code := x.do(randomToken("", 40), "add", "AWS_TEST", "--provider", "aws", "--agents")
	must(t, code == 0, "add: %s", out)
	aws := func(env []string, args ...string) (string, bool) {
		x.t.Helper()
		o, e, _ := x.run(x.proj, "", x.sandbox.env(append(append([]string{}, x.env...), env...)...), twBin, append([]string{"run", "-t", "AWS_TEST", "--", "aws"}, args...)...)
		return o + e, strings.Contains(o, "GOT")
	}

	// Not asked for: nothing changes for the key.
	out, got := aws(nil, "s3", "rm", "s3://b/k")
	must(t, got && len(x.prompts()) == 0, "rules held for a key nobody asked them for: %s", out)
	out, _ = x.do("", "rules", "test", "-t", "AWS_TEST", "--", "aws", "s3", "rm", "s3://b/k")
	must(t, strings.Contains(out, "is admin") && strings.Contains(out, "as before"), "test: %s", out)

	// Asked for: reads pass, a change asks once an hour, admin every time.
	out, code = x.do("", "edit", "AWS_TEST", "--ask-to-push")
	must(t, code != 0 && strings.Contains(out, "--ask-to-change"), "--ask-to-push on an AWS key: %s", out)
	out, code = x.do("", "edit", "AWS_TEST", "--ask-to-change")
	must(t, code == 0, "--ask-to-change: %s", out)
	out, _ = x.do("", "rules", "explain", "AWS_TEST")
	must(t, strings.Contains(out, "ocluso's rules for AWS keys") && strings.Contains(out, "--no-ask-to-change"), "explain: %s", out)
	out, got = aws(nil, "ec2", "describe-instances")
	must(t, got && len(x.prompts()) == 0, "read asked: %s", out)
	out, got = aws(nil, "s3", "cp", "./f", "s3://b/k")
	p := x.prompts()
	must(t, got && len(p) == 1 && strings.Contains(p[0], "aws s3 cp"), "write: %s %q", out, p)
	out, got = aws(nil, "ec2", "start-instances", "--instance-ids", "i-1")
	must(t, got && len(x.prompts()) == 0, "the write window didn't hold: %s", out)
	for i := range 2 {
		out, got = aws(nil, "secretsmanager", "get-secret-value", "--secret-id", "db")
		p = x.prompts()
		must(t, got && len(p) == 1 && strings.Contains(p[0], "aws secretsmanager get-secret-value"), "admin %d: %s %q", i, out, p)
	}
	out, code = x.do("", "edit", "AWS_TEST", "--no-ask-to-change")
	must(t, code == 0, "--no-ask-to-change: %s", out)
	out, got = aws(nil, "s3", "rm", "s3://b/k")
	must(t, got && len(x.prompts()) == 0, "off again: %s", out)
	out, code = x.do("", "edit", "API_KEY", "--provider", "openai", "--ask-to-change")
	must(t, code != 0 && strings.Contains(out, "is for GitHub and AWS keys"), "an OpenAI key: %s", out)

	// Agents may read but not change.
	x.rules("watch = false\n[[rule]]\nwho = \"agents\"\nclass = [\"write\", \"admin\"]\ndecision = \"deny\"\n")
	for c, want := range map[string]bool{
		"kubectl -n prod get pods": true, "kubectl logs web-1": true, "aws s3 ls s3://b": true, "aws sts get-caller-identity": true,
		"kubectl delete pod web-1": false, "kubectl exec -it web-1 -- sh": false, "kubectl apply -f k8s/": false,
		"aws s3 cp ./f s3://b/k": false, "aws iam create-access-key": false, "kubectl get secret db": false,
	} {
		out, got := x.with(x.proj, claude1, strings.Fields(c)...)
		must(t, got == want, "agent %s: got the key %v: %s", c, got, out)
	}
	out, got = x.with(x.proj, nil, "kubectl", "delete", "pod", "web-1")
	must(t, got, "a person was counted: %s", out)

	// The read-secret rule still holds for kubectl and aws.
	x.rules("watch = false\n[[rule]]\nwho = \"agents\"\naction = \"read-secret\"\ndecision = \"deny\"\n")
	for _, c := range []string{"kubectl get secret db -o yaml", "aws ssm get-parameter --name n --with-decryption", "aws secretsmanager get-secret-value --secret-id x"} {
		out, got := x.with(x.proj, claude1, strings.Fields(c)...)
		must(t, !got && strings.Contains(out, "closed to reading keys and secrets"), "%s: %s", c, out)
	}
	_, got = x.with(x.proj, claude1, "kubectl", "delete", "pod", "x")
	must(t, got, "read-secret refused a delete")
}
