package kubeconf

import (
	"strings"
	"testing"
)

var plug = Exec{Command: "/usr/local/bin/ocluso", Args: []string{"kube-login", "kube-dev"}, Env: [][2]string{{"OCLUSO_HOME", "/x y"}}}

const head = "# mine\napiVersion: v1\nclusters:\n- cluster:\n    server: https://x\n  name: users\ncurrent-context: dev # now\n"

func TestOnlyTheLoginChanges(t *testing.T) {
	for name, c := range map[string][2]string{
		"kubectl":       {"users:\n- name: other\n  user:\n    token: keep\n- name: dev\n  user:\n", "    token: abc123\n"},
		"user first":    {"users:\n- user:\n", "    token: \"abc123\"\n"},
		"indented list": {"users:\n  - name: 'dev'\n    user:\n", "      token: 'abc123'\n"},
		"with comments": {"users:\n\n# people\n- name: dev\n  # login\n  user:\n    # from the admin\n", "    token: abc123\n"},
	} {
		tail := ""
		if name == "user first" {
			tail = "  name: dev\n"
		}
		if name != "indented list" {
			tail += "- name: last\n  user: {}\n"
		}
		tail += "preferences: {}\n"
		for _, crlf := range []bool{false, true} {
			in := head + c[0] + c[1] + tail
			before, after := head+c[0], tail
			if crlf {
				in, before, after = strings.ReplaceAll(in, "\n", "\r\n"), strings.ReplaceAll(before, "\n", "\r\n"), strings.ReplaceAll(after, "\n", "\r\n")
			}
			out, err := SetExec(in, "dev", map[string]string{"token": "abc123"}, plug)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !strings.HasPrefix(out, before) || !strings.HasSuffix(out, after) || strings.Contains(out, "abc123") || !strings.Contains(out, `"kube-dev"`) || crlf && strings.Count(out, "\n") != strings.Count(out, "\r\n") {
				t.Errorf("%s: %q", name, out)
			}
			back, err := SetSecrets(out, "dev", [][2]string{{"token", "abc123"}})
			if err != nil || len(split(back)) != len(split(in)) || !strings.HasPrefix(back, before) || !strings.HasSuffix(back, after) || !strings.Contains(back, `token: "abc123"`) {
				t.Errorf("%s back: %v %q", name, err, back)
			}
		}
	}
}

func TestCertificateAndNoFinalNewline(t *testing.T) {
	in := head + "users:\n- name: a:b@c\n  user:\n    client-certificate-data: Q0VSVA==\n    client-key-data: S0VZ"
	want := map[string]string{"client-certificate-data": "Q0VSVA==", "client-key-data": "S0VZ"}
	out, err := SetExec(in, "a:b@c", want, plug)
	if err != nil || strings.Contains(out, "S0VZ") || strings.Contains(out, "Q0VSVA") || strings.HasSuffix(out, "\n") {
		t.Fatalf("%v %q", err, out)
	}
	back, err := SetSecrets(out, "a:b@c", [][2]string{{"client-certificate-data", "Q0VSVA=="}, {"client-key-data", "S0VZ"}})
	if err != nil || strings.ReplaceAll(back, `"`, "") != in {
		t.Fatalf("%v %q", err, back)
	}
}

func TestOtherLayoutsAreLeft(t *testing.T) {
	for name, in := range map[string]string{
		"json":         `{"users":[{"name":"dev","user":{"token":"abc123"}}]}`,
		"flow":         "users:\n- name: dev\n  user: {token: abc123}\n",
		"block scalar": "users:\n- name: dev\n  user:\n    token: |\n      abc123\n",
		"anchor":       "users:\n- name: dev\n  user: &x\n    token: abc123\n",
		"alias":        "users:\n- name: dev\n  user: *x\n",
		"merge key":    "users:\n- name: dev\n  user:\n    <<: *x\n    token: abc123\n",
		"two lists":    "users:\n- name: dev\n  user:\n    token: abc123\nusers:\n- name: x\n  user: {}\n",
		"twice":        "users:\n- name: dev\n  user:\n    token: abc123\n- name: dev\n  user:\n    token: abc123\n",
		"two tokens":   "users:\n- name: dev\n  user:\n    token: abc123\n    token: abc123\n",
		"more fields":  "users:\n- name: dev\n  user:\n    as: root\n    token: abc123\n",
		"tabs":         "users:\n- name: dev\n  user:\n    token:\tabc123\n",
		"other value":  "users:\n- name: dev\n  user:\n    token: other\n",
		"two lines":    "users:\n- name: dev\n  user:\n    token: abc\n      123\n",
		"documents":    "a: b\n---\nusers:\n- name: dev\n  user:\n    token: abc123\n",
		"missing":      "users:\n- name: x\n  user:\n    token: abc123\n",
		"comment":      "users:\n- name: dev\n  user:\n    token: abc123 # x\n",
		"none":         "apiVersion: v1\n",
		"empty":        "",
	} {
		if out, err := SetExec(in, "dev", map[string]string{"token": "abc123"}, plug); err == nil {
			t.Errorf("%s: %q", name, out)
		}
	}
}

func TestRemove(t *testing.T) {
	in := "# mine\napiVersion: v1\nclusters:\n- cluster:\n    server: https://127.0.0.1:1\n  name: kind-old\n- cluster:\n    server: https://x\n  name: prod\n" +
		"contexts:\n- context: {cluster: kind-old, user: kind-old}\n  name: kind-old\n- context:\n    cluster: prod\n    user: admin\n  name: prod\ncurrent-context: prod\n" +
		"users:\n- name: kind-old\n  user:\n    client-key-data: S0VZ\n- name: admin\n  user:\n    token: abc\n"
	out, err := Remove(in, "contexts", []string{"kind-old"})
	if err == nil {
		out, err = Remove(out, "clusters", []string{"kind-old"})
	}
	if err == nil {
		out, err = Remove(out, "users", []string{"kind-old"})
	}
	want := "# mine\napiVersion: v1\nclusters:\n- cluster:\n    server: https://x\n  name: prod\n" +
		"contexts:\n- context:\n    cluster: prod\n    user: admin\n  name: prod\ncurrent-context: prod\n" +
		"users:\n- name: admin\n  user:\n    token: abc\n"
	if err != nil || out != want {
		t.Fatalf("%v %q", err, out)
	}
	for name, c := range map[string]string{
		"missing":    "users:\n- name: x\n  user: {}\n",
		"twice":      "users:\n- name: dev\n  user: {}\n- name: dev\n  user: {}\n",
		"flow":       "users: [{name: dev, user: {}}]\n",
		"deep name":  "users:\n- user:\n    name: dev\n",
		"odd name":   "users:\n- name: &a dev\n  user: {}\n",
		"two lists":  "users:\n- name: dev\nusers:\n- name: x\n",
		"no list":    "apiVersion: v1\n",
		"tabs":       "users:\n- name: dev\n\tuser: {}\n",
		"documents":  "a: b\n---\nusers:\n- name: dev\n",
		"not a list": "users:\n  dev: {}\n",
	} {
		if out, err := Remove(c, "users", []string{"dev"}); err == nil {
			t.Errorf("%s: %q", name, out)
		}
	}
}
