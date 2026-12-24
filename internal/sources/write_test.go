package sources

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// keeper puts a stand-in for a manager's CLI on an otherwise empty PATH. It
// keeps one secret in the file $D/kept, so that a write can be read back, and
// notes each start in $D/calls: the arguments, joined with |.
func keeper(t *testing.T, name, script string) (o Options, calls func() []string, kept func() string, dir string) {
	t.Helper()
	dir = t.TempDir()
	body := "#!/bin/sh\nD='" + dir + "'\n( IFS='|'; echo \"$*\" ) >> \"$D/calls\"\n" + script + "\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/bin:/usr/bin") // the stand-ins use cat, sed and base64
	settle = time.Millisecond
	return Options{Home: t.TempDir(), Timeout: 20 * time.Second}, func() []string {
			b, _ := os.ReadFile(filepath.Join(dir, "calls"))
			return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		}, func() string {
			b, _ := os.ReadFile(filepath.Join(dir, "kept"))
			return string(b)
		}, dir
}

const jsonEscaped = `"$(sed 's/\\/\\\\/g; s/"/\\"/g' "$D/kept")"`

// stores lists, for each manager that can be written: a reference, the
// stand-in, and the arguments of the call that changes or makes the secret.
var stores = []struct{ id, bin, ref, script, update, create string }{
	{"vault", "vault", "vault://secret/team/api#token",
		`case "$2" in
get) [ -f "$D/kept" ] || { echo "No value found at secret/data/team/api" >&2; exit 2; }; cat "$D/kept";;
*) cat > "$D/kept";;
esac`,
		"kv|patch|secret/team/api|token=-", "kv|put|-cas=0|secret/team/api|token=-"},
	{"aws-sm", "aws", "aws-sm://team/api?region=eu-west-1",
		`case "$2" in
get-secret-value) [ -f "$D/kept" ] || { echo "An error occurred (ResourceNotFoundException) when calling the GetSecretValue operation: Secrets Manager can't find the specified secret." >&2; exit 254; }
  printf '{"SecretString":"%s"}' ` + jsonEscaped + `;;
*) cat > "$D/kept"; echo '{}';;
esac`,
		"secretsmanager|put-secret-value|--secret-id|team/api|--secret-string|file:///dev/stdin|--output|json|--region|eu-west-1",
		"secretsmanager|create-secret|--name|team/api|--secret-string|file:///dev/stdin|--output|json|--region|eu-west-1"},
	{"aws-ssm", "aws", "aws-ssm://team/api?region=eu-west-1",
		`case "$2" in
get-parameter) [ -f "$D/kept" ] || { echo "An error occurred (ParameterNotFound) when calling the GetParameter operation: " >&2; exit 254; }
  printf '{"Parameter":{"Value":"%s"}}' ` + jsonEscaped + `;;
*) cat > "$D/kept"; echo '{"Version":2}';;
esac`,
		"ssm|put-parameter|--name|/team/api|--overwrite|--value|file:///dev/stdin|--output|json|--region|eu-west-1",
		"ssm|put-parameter|--name|/team/api|--type|SecureString|--value|file:///dev/stdin|--output|json|--region|eu-west-1"},
	{"gcp-sm", "gcloud", "gcp-sm://my-project/api",
		`case "$3" in
access) [ -f "$D/kept" ] || { echo "ERROR: (gcloud.secrets.versions.access) NOT_FOUND: Secret [projects/1/secrets/api] not found or has no versions." >&2; exit 1; }
  base64 < "$D/kept" | tr -d '\n';;
*) cat > "$D/kept"; echo "Created version [2] of the secret [api]." >&2;;
esac`,
		"secrets|versions|add|api|--project=my-project|--data-file=-|--quiet",
		"secrets|create|api|--project=my-project|--replication-policy=automatic|--data-file=-|--quiet"},
	{"azure-kv", "az", "azure-kv://my-vault/api",
		`case "$3" in
show) [ -f "$D/kept" ] || { echo "(SecretNotFound) A secret with (name/id) api was not found in this key vault." >&2; exit 1; }
  printf '{"value":"%s","contentType":"text/plain","tags":{"team":"core","file-encoding":"utf-8"}}' ` + jsonEscaped + `;;
*) cat > "$D/kept";;
esac`,
		"keyvault|secret|set|--vault-name|my-vault|--name|api|--file|/dev/stdin|--encoding|utf-8|--content-type=text/plain|--tags|team=core|--output|none|--only-show-errors",
		"keyvault|secret|set|--vault-name|my-vault|--name|api|--file|/dev/stdin|--encoding|utf-8|--output|none|--only-show-errors"},
	{"doppler", "doppler", "doppler://backend/prd/API_KEY",
		`case "$2" in
get) [ -f "$D/kept" ] || { echo "Doppler Error: Could not find requested secret: API_KEY" >&2; exit 1; }; cat "$D/kept";;
*) cat > "$D/kept";;
esac`,
		"secrets|set|API_KEY|--project|backend|--config|prd|--no-interactive|--silent",
		"secrets|set|API_KEY|--project|backend|--config|prd|--no-interactive|--silent"},
	{"infisical", "infisical", "infisical://PROJ/prod/backend/API_KEY",
		`case "$3" in
get) cat "$D/kept" 2>/dev/null || echo "*not found*";;
*) cat > "$D/kept"; env | grep -c INFISICAL_TOKEN > "$D/token" || true;;
esac`,
		"secrets-manager|secrets|update|API_KEY=@/dev/stdin|--projectId|PROJ|--env|prod|--path|/backend|--type|shared|--silent",
		"secrets-manager|secrets|create|API_KEY=@/dev/stdin|--projectId|PROJ|--env|prod|--path|/backend|--type|shared|--silent"},
}

func write(o Options, ref, value string, create bool) error {
	s, err := Parse(ref)
	if err != nil {
		return err
	}
	_, err = NewBackend(s, nil, o).Write(ref, value, create)
	return err
}

const newer = "newer-" + secret

func TestWriteChangesAValueThatIsThere(t *testing.T) {
	for _, c := range stores {
		t.Run(c.id, func(t *testing.T) {
			t.Setenv("INFISICAL_TOKEN", "a-machine-token")
			o, calls, kept, dir := keeper(t, c.bin, c.script)
			os.WriteFile(filepath.Join(dir, "kept"), []byte(secret), 0o600)
			if err := write(o, c.ref, newer, false); err != nil {
				t.Fatal(err)
			}
			if kept() != newer {
				t.Fatalf("kept %q", kept())
			}
			got := calls()
			if n := len(got); n < 3 || !contains(got, c.update) {
				t.Fatalf("ran\n  %s\nwant a call\n  %s", strings.Join(got, "\n  "), c.update)
			}
			if strings.Contains(strings.Join(got, "\n"), newer) {
				t.Fatal("the value was an argument")
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "token")); c.id == "infisical" && strings.TrimSpace(string(b)) != "0" {
				t.Fatal("wrote with INFISICAL_TOKEN set")
			}
			// The same value again changes nothing.
			if err := write(o, c.ref, newer, false); err != nil || len(calls()) != len(got)+1 {
				t.Fatalf("same value: %v, %d calls", err, len(calls())-len(got))
			}
		})
	}
}

// Rewrite proves that a write is taken, and changes no value.
func TestRewriteSendsTheSameValue(t *testing.T) {
	for _, c := range stores {
		t.Run(c.id, func(t *testing.T) {
			o, calls, kept, dir := keeper(t, c.bin, c.script)
			os.WriteFile(filepath.Join(dir, "kept"), []byte(secret), 0o600)
			s, _, err := parse(c.ref)
			if err != nil {
				t.Fatal(err)
			}
			got, err := NewBackend(s, nil, o).Rewrite(c.ref)
			if err != nil || got != secret || kept() != secret {
				t.Fatalf("%v; returned %q, kept %q", err, got, kept())
			}
			if ran := calls(); !contains(ran, c.update) || strings.Contains(strings.Join(ran, "\n"), secret) {
				t.Fatalf("ran\n  %s\nwant a call\n  %s, and the value in none", strings.Join(ran, "\n  "), c.update)
			}
		})
	}
	// Nothing there, or a manager that is only read: no proof, and nothing sent.
	o, calls, _, _ := keeper(t, "vault", `echo "No value found at secret/data/api" >&2; exit 2`)
	s, _, _ := parse("vault://secret/api#token")
	if _, err := NewBackend(s, nil, o).Rewrite("vault://secret/api#token"); err == nil || len(calls()) != 1 {
		t.Fatalf("a missing secret: %v, %d calls", err, len(calls()))
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestWriteMakesANewSecretOnlyWhereNothingIs(t *testing.T) {
	for _, c := range stores {
		t.Run(c.id, func(t *testing.T) {
			o, calls, kept, _ := keeper(t, c.bin, c.script)
			if err := write(o, c.ref, newer, true); err != nil {
				t.Fatal(err)
			}
			if kept() != newer || !contains(calls(), c.create) {
				t.Fatalf("kept %q after\n  %s\nwant a call\n  %s", kept(), strings.Join(calls(), "\n  "), c.create)
			}
			// Taken now: left alone, and the tool is only asked to read.
			n := len(calls())
			err := write(o, c.ref, "another-"+secret, true)
			var e *Error
			if !errors.As(err, &e) || e.Kind != Exists || kept() != newer || len(calls()) != n+1 {
				t.Fatalf("%v; kept %q; %d calls", err, kept(), len(calls())-n)
			}
		})
	}
}

func TestWriteMissingSecretIsNotMade(t *testing.T) {
	for _, c := range stores {
		o, calls, kept, _ := keeper(t, c.bin, c.script)
		err := write(o, c.ref, newer, false)
		var e *Error
		if !errors.As(err, &e) || e.Kind != NotFound || kept() != "" || len(calls()) != 1 {
			t.Errorf("%s: %v; kept %q; %d calls", c.id, err, kept(), len(calls()))
		}
	}
}

func TestWriteKeepsTheOtherFields(t *testing.T) {
	before := `{"user":"deploy","token":"` + secret + `","port":5432,"note":"a \"b\" <c>"}`
	after := `{"user":"deploy","token":"` + newer + `","port":5432,"note":"a \"b\" <c>"}`
	for _, c := range stores {
		if c.id != "aws-sm" && c.id != "aws-ssm" && c.id != "gcp-sm" && c.id != "azure-kv" {
			continue
		}
		t.Run(c.id, func(t *testing.T) {
			o, _, kept, dir := keeper(t, c.bin, c.script)
			os.WriteFile(filepath.Join(dir, "kept"), []byte(before), 0o600)
			ref := strings.Replace(c.ref, "/api", "/api#token", 1)
			if err := write(o, ref, newer, false); err != nil {
				t.Fatal(err)
			}
			if kept() != after {
				t.Fatalf("kept %s", kept())
			}
			// A field that is not there is not added.
			err := write(o, strings.Replace(c.ref, "/api", "/api#other", 1), newer, false)
			var e *Error
			if !errors.As(err, &e) || e.Kind != NoField || kept() != after {
				t.Fatalf("%v; kept %s", err, kept())
			}
		})
	}
}

func TestWriteNewSecretWithAField(t *testing.T) {
	for _, c := range stores {
		if c.id != "aws-sm" && c.id != "gcp-sm" && c.id != "azure-kv" {
			continue
		}
		o, _, kept, _ := keeper(t, c.bin, c.script)
		if err := write(o, strings.Replace(c.ref, "/api", "/api#token", 1), newer, true); err != nil || kept() != `{"token":"`+newer+`"}` {
			t.Errorf("%s: %v; kept %s", c.id, err, kept())
		}
	}
}

func TestWriteRefusals(t *testing.T) {
	for _, c := range []struct{ name, bin, script, ref, value, says string }{
		{"a manager that is only read", "op", "echo " + secret, "op://Private/GitHub/token", newer, "only read"},
		{"several lines", "vault", "echo " + secret, "vault://secret/api#token", "a\nb", "several lines"},
		{"an empty value", "vault", "echo " + secret, "vault://secret/api#token", "", "empty"},
		{"one version in Google", "gcloud", "printf c3RhbmQtaW4tdmFsdWUtMDEyMzQ1Njc4OQ", "gcp-sm://my-project/api/3", newer, "one version"},
		{"one version in Azure", "az", `printf '{"value":"` + secret + `"}'`, "azure-kv://my-vault/api/0123abcd", newer, "one version"},
		{"a parameter by ARN", "aws", `printf '{"Parameter":{"Value":"` + secret + `"}}'`, "aws-ssm://arn:aws:ssm:eu-west-1:123456789012:parameter/team/api", newer, "by its name only"},
		{"a tag az can't take", "az", `printf '{"value":"` + secret + `","tags":{"-x":"1"}}'`, "azure-kv://my-vault/api", newer, "would lose it"},
		{"a field name with =", "vault", "echo " + secret, "vault://secret/api#a=b", newer, "can't write a field"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, calls, kept, _ := keeper(t, c.bin, c.script)
			err := write(o, c.ref, c.value, false)
			if err == nil || !strings.Contains(err.Error(), c.says) || kept() != "" {
				t.Fatalf("%v; kept %q", err, kept())
			}
			for _, l := range calls() {
				for _, w := range strings.Split(l, "|") {
					if w == "set" || w == "put" || w == "patch" || w == "add" || w == "put-secret-value" || w == "put-parameter" {
						t.Fatalf("ran %s", l)
					}
				}
			}
		})
	}
}

// What Vault 2.2.3 was seen to answer.
func TestVaultSaysSo(t *testing.T) {
	const cas = `echo "Error writing data to secret/data/team/api: Error making API request. URL: PUT http://127.0.0.1:8200/v1/secret/data/team/api Code: 400. Errors: * check-and-set parameter did not match the current version" >&2; exit 2`
	for _, c := range []struct {
		name, script string
		create       bool
		kind, says   string
	}{
		{"a deleted secret that can be restored: not made over", `case "$2" in get) echo "No data found at secret/data/team/api" >&2; exit 2;; *) ` + cas + `;; esac`, true, Exists, "deleted there and can still be restored"},
		{"a deleted secret: nothing to replace", `echo "No data found at secret/data/team/api" >&2; exit 2`, false, NotFound, "no such secret"},
		{"taken since ocluso looked", `case "$2" in get) echo "No value found at secret/data/team/api" >&2; exit 2;; *) ` + cas + `;; esac`, true, Exists, "does not overwrite"},
		{"KV version 1", `case "$2" in get) echo ` + secret + `;; *) echo "KV engine mount must be version 2 for patch support" >&2; exit 2;; esac`, false, Failed, "KV version 1"},
		{"no such mount", `echo 'Error making API request. Code: 403. Errors: * preflight capability check returned 403, please ensure client'"'"'s policies grant access to path "secret/team/api/"' >&2; exit 2`, true, "", "no secrets engine at that mount"},
		{"a token that ended", `echo "Error making API request. Code: 403. Errors: * 2 errors occurred: * permission denied * invalid token" >&2; exit 2`, false, SignedOut, "vault login"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _, kept, _ := keeper(t, "vault", c.script)
			err := write(o, "vault://secret/team/api#token", newer, c.create)
			var e *Error
			if err == nil || !strings.Contains(err.Error(), c.says) || kept() != "" || c.kind != "" && (!errors.As(err, &e) || e.Kind != c.kind) {
				t.Fatalf("%v; kept %q", err, kept())
			}
		})
	}
}

// What AWS was seen to answer for a secret that is scheduled for deletion.
func TestAWSSecretScheduledForDeletion(t *testing.T) {
	const gone = `echo "aws: [ERROR]: An error occurred (InvalidRequestException) when calling the GetSecretValue operation: You can't perform this operation on the secret because it was marked for deletion." >&2; exit 254`
	for _, create := range []bool{true, false} {
		o, calls, kept, _ := keeper(t, "aws", gone)
		err := write(o, "aws-sm://team/api?region=eu-west-1", newer, create)
		var e *Error
		if !errors.As(err, &e) || e.Kind != Exists || !strings.Contains(e.Msg, "scheduled for deletion") || kept() != "" || len(calls()) != 1 {
			t.Errorf("create %v: %v; %d calls", create, err, len(calls()))
		}
	}
}

func TestWriteThatDidNotTakeIsNoticed(t *testing.T) {
	o, _, _, _ := keeper(t, "doppler", `case "$2" in get) echo `+secret+`;; *) cat > /dev/null;; esac`)
	err := write(o, "doppler://backend/prd/API_KEY", newer, false)
	if err == nil || !strings.Contains(err.Error(), "still answers with another one") {
		t.Fatal(err)
	}
}

func TestWriteErrorDoesNotShowTheValue(t *testing.T) {
	// The tool repeats what it was sent, and what it was reading before.
	o, _, _, _ := keeper(t, "doppler", `case "$2" in get) echo `+secret+`;; *) echo "Doppler Error: cannot store $(cat)" >&2; exit 1;; esac`)
	err := write(o, "doppler://backend/prd/API_KEY", newer, false)
	if err == nil || strings.Contains(err.Error(), newer) || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "cannot store") {
		t.Fatal(err)
	}
	o, _, _, _ = keeper(t, "aws", `case "$2" in get-secret-value) printf '{"SecretString":"%s"}' `+secret+`;; *) echo "An error occurred (AccessDeniedException) when calling the PutSecretValue operation: User is not authorized to perform: secretsmanager:PutSecretValue" >&2; exit 254;; esac`)
	err = write(o, "aws-sm://team/api", newer, false)
	var e *Error
	if !errors.As(err, &e) || e.Kind != Forbidden || !strings.Contains(e.Msg, "not allowed to change") {
		t.Fatal(err)
	}
}

func TestOlderInfisicalWrites(t *testing.T) {
	o, calls, kept, dir := keeper(t, "infisical", `case "$1" in secrets-manager) echo 'Error: unknown command "secrets-manager" for "infisical"' >&2; exit 1;; esac
case "$2" in get) cat "$D/kept";; set) cat > "$D/kept";; esac`)
	os.WriteFile(filepath.Join(dir, "kept"), []byte(secret), 0o600)
	if err := write(o, "infisical://PROJ/prod/API_KEY", newer, false); err != nil || kept() != newer {
		t.Fatal(err, kept())
	}
	if want := "secrets|set|API_KEY=@/dev/stdin|--projectId|PROJ|--env|prod|--path|/|--type|shared|--silent"; !contains(calls(), want) {
		t.Fatalf("ran\n  %s", strings.Join(calls(), "\n  "))
	}
}

func TestSetField(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":"1"}`:                        `{"a":"x\"y"}`,
		`{ "b" : [1, {"a":"no"}], "a":1 }`: `{"b":[1, {"a":"no"}],"a":"x\"y"}`,
		`{"a":"1","a":"2"}`:                `{"a":"x\"y","a":"x\"y"}`,
	} {
		if got, err := setField(in, "a", `x"y`); got != want || err != nil {
			t.Errorf("%s: %s %v", in, got, err)
		}
	}
	for _, in := range []string{``, `"a"`, `[{"a":1}]`, `{"a":"1"} {"a":"2"}`, `{"a":"1"`, `{"b":"1"}`} {
		if got, err := setField(in, "a", "x"); err == nil {
			t.Errorf("%s: %s", in, got)
		}
	}
}
