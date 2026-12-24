package sources

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const secret = "stand-in-value-0123456789"

// tool puts a stand-in for a manager's CLI on an otherwise empty PATH, so no
// real one can run. It writes its arguments, one per line, to argv.
func tool(t *testing.T, name, script string) (o Options, argv func() string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "argv")
	body := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '" + log + "'\n" + script + "\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return Options{Home: t.TempDir(), Timeout: 20 * time.Second}, func() string {
		b, _ := os.ReadFile(log)
		return strings.ReplaceAll(strings.TrimSuffix(string(b), "\n"), "\n", "|")
	}
}

func read(o Options, ref string) (string, error) {
	s, err := Parse(ref)
	if err != nil {
		return "", err
	}
	return NewBackend(s, nil, o).Read(ref)
}

func TestReads(t *testing.T) {
	b64 := base64.URLEncoding.EncodeToString([]byte(secret + "\n"))
	arn := "arn:aws:secretsmanager:us-west-2:123456789012:secret:My/Test-a1b2c3"
	item := `{"object":"item","id":"99ee88d2-6046-4ea7-92c2-acac464b1412","name":"My API","notes":null,"login":{"username":"me","password":"` + secret + `"},"fields":[{"name":"api key","value":"` + secret + `","type":1}]}`
	for _, c := range []struct{ ref, bin, out, argv string }{
		{"op://Private/Git Hub/token", "op", secret, "read|--no-newline|op://Private/Git Hub/token"},
		{"op://v/i/section/field", "op", secret, "read|--no-newline|op://v/i/section/field"},
		{"op://v/i/one-time password?attribute=otp", "op", secret, "read|--no-newline|op://v/i/one-time password?attribute=otp"},
		{"op://v/i/s/private key?ssh-format=openssh&account=acme.1password.eu", "op", secret, "read|--no-newline|op://v/i/s/private key?ssh-format=openssh|--account|acme.1password.eu"},
		{"vault://secret/team/api#token", "vault", secret, "kv|get|-field=token|secret/team/api"},
		{"vault://secret/api#token", "bao", secret, "kv|get|-field=token|secret/api"},
		{"aws-sm://prod/api", "aws", `{"Name":"prod/api","SecretString":"` + secret + `"}`, "secretsmanager|get-secret-value|--secret-id|prod/api|--output|json"},
		{"aws-sm://prod/api#tok?region=eu-west-1&profile=work", "aws", `{"SecretString":"{\"tok\":\"` + secret + `\",\"x\":1}"}`,
			"secretsmanager|get-secret-value|--secret-id|prod/api|--output|json|--region|eu-west-1|--profile|work"},
		{"aws-sm://prod/api?region=eu-west-1#tok", "aws", `{"SecretString":"{\"tok\":\"` + secret + `\"}"}`, "secretsmanager|get-secret-value|--secret-id|prod/api|--output|json|--region|eu-west-1"},
		{"aws-sm://" + arn, "aws", `{"SecretString":"` + secret + `"}`, "secretsmanager|get-secret-value|--secret-id|" + arn + "|--output|json|--region|us-west-2"},
		{"aws-ssm://prod/api", "aws", `{"Parameter":{"Type":"SecureString","Value":"` + secret + `"}}`, "ssm|get-parameter|--with-decryption|--name|/prod/api|--output|json"},
		{"aws-ssm:///prod/api:3", "aws", `{"Parameter":{"Value":"` + secret + `"}}`, "ssm|get-parameter|--with-decryption|--name|/prod/api:3|--output|json"},
		{"aws-ssm://plain", "aws", `{"Parameter":{"Value":"` + secret + `"}}`, "ssm|get-parameter|--with-decryption|--name|plain|--output|json"},
		{"gcp-sm://my-proj/api", "gcloud", b64, "secrets|versions|access|latest|--secret=api|--project=my-proj|--format=get(payload.data)|--quiet"},
		{"gcp-sm://example.com:my-proj/api/7", "gcloud", b64, "secrets|versions|access|7|--secret=api|--project=example.com:my-proj|--format=get(payload.data)|--quiet"},
		{"azure-kv://my-vault/api", "az", `{"id":"https://x","name":"api","value":"` + secret + `"}`, "keyvault|secret|show|--vault-name|my-vault|--name|api|--output|json|--only-show-errors"},
		{"azure-kv://my-vault/api/0123abcd", "az", `{"value":"` + secret + `"}`, "keyvault|secret|show|--vault-name|my-vault|--name|api|--version|0123abcd|--output|json|--only-show-errors"},
		{"bw://My API/password", "bw", item, "get|item|My API|--nointeraction"},
		{"bw://99ee88d2-6046-4ea7-92c2-acac464b1412/api key", "bw", item, "get|item|99ee88d2-6046-4ea7-92c2-acac464b1412|--nointeraction"},
		{"doppler://backend/prd/API_KEY", "doppler", secret, "secrets|get|API_KEY|--plain|--project|backend|--config|prd"},
		{"infisical://1234-ab/prod/API_KEY", "infisical", secret, "secrets-manager|secrets|get|API_KEY|--projectId|1234-ab|--env|prod|--path|/|--plain|--silent"},
		{"infisical://1234-ab/prod/a/b/API_KEY", "infisical", secret, "secrets-manager|secrets|get|API_KEY|--projectId|1234-ab|--env|prod|--path|/a/b|--plain|--silent"},
	} {
		o, argv := tool(t, c.bin, "/bin/cat <<'END'\n"+c.out+"\nEND")
		v, err := read(o, c.ref)
		if err != nil || v != secret {
			t.Errorf("%s: %q %v", c.ref, v, err)
		}
		if argv() != c.argv {
			t.Errorf("%s ran\n  %s, want\n  %s", c.ref, argv(), c.argv)
		}
	}
}

func TestEveryExampleIsValid(t *testing.T) {
	for _, s := range All {
		if got, err := Parse(s.Example); err != nil || got != s {
			t.Errorf("%s: %v", s.Example, err)
		}
	}
}

func TestOddReferencesAreRejected(t *testing.T) {
	for _, r := range []string{"", "x", "op://", "http://x/y/z", "OP://a/b/c", " op://a/b/c", "ocluso://X",
		"op://a/b", "op://a/b/c/d/e", "op://$HOME/b/c", "op://-a/b/c", "op://a/../c", "op://a/b/c?attribute=x", "op://a/b/c?x=y", "op://a/b/c?attr=otp&attribute=otp", "op://a/b/c?account=evil.com", "op://a/b/c?account=x.1password.com.evil.com", "op://a/b/c?account=--debug", "op://a/b/\u00e9", "op://a/b/c\n", "op://a//c", "op://a/b/c ", "op://a/`id`/c",
		"vault://secret/api", "vault://secret#x", "vault://-secret/api#x", "vault://secret/api#-x", "vault://secret/../sys#x", "vault://secret/@x#f", "vault://secret/a b#x", "vault://secret/a?b#x", "vault://a/b#c#d",
		"aws-sm://", "aws-sm://--debug", "aws-sm://file:///etc/passwd", "aws-sm://x?endpoint-url=http://evil", "aws-sm://x?region=a&region=b", "aws-sm://x?profile=-x", "aws-sm://x?region=eu-west-1 --debug", "aws-sm://x#",
		"aws-sm://x?region=eu-west-1#k?profile=x", "aws-ssm://file://x", "aws-ssm://http://x", "aws-ssm://-x", "aws-ssm://x;id",
		"gcp-sm://p", "gcp-sm://p/-s", "gcp-sm://p/s/v/x", "gcp-sm://--p/s", "azure-kv://v", "azure-kv://v.evil.com/x", "azure-kv://v/s_x", "azure-kv://-v/s",
		"bw://item", "bw://--session/x", "bw://a/b/c", "doppler://p/c", "doppler://p/c/-X", "doppler://p/c/X/Y", "infisical://p/e", "infisical://p/e/../X", "infisical://p/e/--token=x",
		"vault://secret/" + strings.Repeat("a", 3000) + "#x"} {
		if _, err := Parse(r); err == nil {
			t.Errorf("accepted %q", r)
		}
	}
}

func TestFailures(t *testing.T) {
	const aws = "echo >&2; echo 'An error occurred "
	for _, c := range []struct{ name, ref, bin, script, kind, says string }{
		{"op locked", "op://a/b/c", "op", "echo '[ERROR] 2026/01/01 authorization prompt dismissed, please try again' >&2; exit 1", SignedOut, "Unlock the 1Password app"},
		{"op signed out", "op://a/b/c", "op", "echo '[ERROR] You are not currently signed in. Please run `op signin --help`' >&2; exit 1", SignedOut, "op signin"},
		{"op not connected", "op://a/b/c", "op", "echo '[ERROR] No accounts configured for use with 1Password CLI.' >&2; exit 1", SignedOut, "Integrate with 1Password CLI"},
		{"op item", "op://a/b/c", "op", `echo "[ERROR] could not read secret 'op://a/b/c': \"b\" isn't an item in the \"a\" vault." >&2; exit 1`, NotFound, "?account="},
		{"op field", "op://a/b/c", "op", `echo "[ERROR] could not read secret 'op://a/b/c': item 'a/b' does not have a field 'c'" >&2; exit 1`, NoField, "no such field"},
		{"vault expired", "vault://s/a#k", "vault", "printf 'Error making API request.\\n\\nCode: 403. Errors:\\n\\n* permission denied\\n* invalid token\\n' >&2; exit 2", SignedOut, "vault login"},
		{"bao expired", "vault://s/a#k", "bao", "echo '* permission denied' >&2; exit 2", Forbidden, "bao login"},
		{"vault missing", "vault://s/a#k", "vault", "echo 'No value found at s/data/a' >&2; exit 2", NotFound, "no such secret"},
		{"vault field", "vault://s/a#k", "vault", `echo 'Field "k" not present in secret' >&2; exit 1`, NoField, "no such field"},
		{"vault address", "vault://s/a#k", "vault", `echo 'Get "https://127.0.0.1:8200/v1/sys": dial tcp 127.0.0.1:8200: connect: connection refused' >&2; exit 2`, Failed, "VAULT_ADDR"},
		{"aws sso", "aws-sm://a?profile=work", "aws", "echo 'Error when retrieving token from sso: Token has expired and refresh failed' >&2; exit 255", SignedOut, "aws sso login --profile work"},
		{"aws none", "aws-ssm://a", "aws", "echo 'Unable to locate credentials. You can configure credentials by running \"aws configure\".' >&2; exit 253", SignedOut, "Sign in with: aws sso login"},
		{"aws missing", "aws-sm://a", "aws", aws + "(ResourceNotFoundException) when calling the GetSecretValue operation: Secrets Manager cannot find it' >&2; exit 254", NotFound, "no such secret"},
		{"ssm missing", "aws-ssm://a", "aws", aws + "(ParameterNotFound) when calling the GetParameter operation: ' >&2; exit 254", NotFound, "no such secret"},
		{"aws denied", "aws-sm://a", "aws", aws + "(AccessDeniedException) when calling the GetSecretValue operation: User: arn:aws:sts::1:assumed-role/ExpiredToken is not authorized' >&2; exit 254", Forbidden, "not allowed"},
		{"aws region", "aws-sm://a", "aws", `echo 'You must specify a region. You can also configure your region by running "aws configure".' >&2; exit 253`, Failed, "?region="},
		{"aws field", "aws-sm://a#nope", "aws", `echo '{"SecretString":"{\"tok\":\"` + secret + `\"}"}'`, NoField, "no field nope"},
		{"aws which field", "aws-sm://a", "aws", `echo '{"SecretString":"{\"tok\":\"` + secret + `\"}"}'`, NoField, "like #token"},
		{"aws not json", "aws-sm://a#tok", "aws", `echo '{"SecretString":"` + secret + `"}'`, NoField, "leave out #tok"},
		{"aws nested", "aws-sm://a#tok", "aws", `echo '{"SecretString":"{\"tok\":{\"a\":\"` + secret + `\"}}"}'`, NoField, "not text"},
		{"aws binary", "aws-sm://a", "aws", `echo '{"SecretBinary":"AAAA"}'`, BadValue, "binary"},
		{"aws garbage", "aws-sm://a", "aws", "echo " + secret, Failed, "expected form"},
		{"gcloud", "gcp-sm://p/s", "gcloud", "echo 'ERROR: (gcloud.secrets.versions.access) You do not currently have an active account selected.' >&2; exit 1", SignedOut, "gcloud auth login"},
		{"gcloud missing", "gcp-sm://p/s", "gcloud", "echo 'ERROR: (gcloud.secrets.versions.access) NOT_FOUND: Secret [x] not found or has no versions.' >&2; exit 1", NotFound, "no such secret"},
		{"gcloud denied", "gcp-sm://p/s", "gcloud", "echo 'ERROR: (gcloud.secrets.versions.access) PERMISSION_DENIED: no. This command is authenticated as me which is the active account specified by [core/account]. Try gcloud auth login' >&2; exit 1", Forbidden, "not allowed"},
		{"az", "azure-kv://v/s", "az", `echo "ERROR: Please run 'az login' to setup account." >&2; exit 1`, SignedOut, "az login"},
		{"az missing", "azure-kv://v/s", "az", "echo 'ERROR: (SecretNotFound) A secret with (name/id) s was not found in this key vault.' >&2; exit 3", NotFound, "no such secret"},
		{"bw locked", "bw://a/password", "bw", "echo 'Vault is locked.' >&2; exit 1", SignedOut, "bw unlock"},
		{"bw several", "bw://a/password", "bw", "echo 'More than one result was found. Try getting a specific object by `id` instead.' >&2; exit 1", NotFound, "item's ID"},
		{"bw missing", "bw://a/password", "bw", "echo 'Not found.' >&2; exit 1", NotFound, "no such secret"},
		{"bw similar name", "bw://api/password", "bw", `echo '{"id":"1","name":"old-api","login":{"password":"` + secret + `"}}'`, NotFound, "exactly that name"},
		{"bw field", "bw://a/nope", "bw", `echo '{"id":"1","name":"a","login":{"password":"` + secret + `"}}'`, NoField, "custom field"},
		{"doppler", "doppler://p/c/X", "doppler", "echo 'Doppler Error: you must provide a token' >&2; exit 1", SignedOut, "doppler login"},
		{"doppler missing", "doppler://p/c/X", "doppler", "echo 'Doppler Error: Could not find requested secret: X' >&2; exit 1", NotFound, "no such secret"},
		{"infisical missing", "infisical://p/e/X", "infisical", "exit 0", NotFound, "no such secret"},
		{"infisical placeholder", "infisical://p/e/X", "infisical", "echo '*not found*'", NotFound, "no such secret"},
		{"op denied", "op://a/b/c", "op", "echo \"[ERROR] (403) Forbidden: You don't have permission to perform this action.\" >&2; exit 1", Forbidden, "not allowed"},
		{"az denied", "azure-kv://v/s", "az", "echo 'ERROR: (Forbidden) Caller is not authorized to perform action on resource. Inner error: ForbiddenByRbac. Try az login' >&2; exit 1", Forbidden, "not allowed"},
		{"doppler denied", "doppler://p/c/X", "doppler", "echo 'Doppler Error: This token does not have access to requested project' >&2; exit 1", Forbidden, "not allowed"},
		{"infisical denied", "infisical://p/e/X", "infisical", "echo 'error: CallGetRawSecretsV3: Unsuccessful response [status-code=403]. Run infisical login' >&2; exit 1", Forbidden, "not allowed"},
		// The user's own names must not decide what an error means.
		{"op name 1", "op://a/Sign in with Apple/c", "op", "echo '[ERROR] could not find item Sign in with Apple in vault a' >&2; exit 1", NotFound, "no such vault or item"},
		{"op name 2", "op://a/Sign in with Apple/c", "op", "echo '[ERROR] odd trouble with Sign in with Apple' >&2; exit 1", Failed, "odd trouble"},
		{"op name by ID", "op://a/abc/c", "op", "echo '[ERROR] odd trouble with \"Signed in users\"' >&2; exit 1", Failed, "odd trouble"},
		{"op plain words", "op://vault/item/field", "op", `echo "[ERROR] \"item\" isn't an item in the \"vault\" vault." >&2; exit 1`, NotFound, "no such vault or item"},
		{"op signed out, such a name", "op://a/Sign in with Apple/c", "op", "echo '[ERROR] You are not currently signed in' >&2; exit 1", SignedOut, "Unlock"},
		{"bw name", "bw://Master password/password", "bw", "echo 'Cannot decrypt Master password' >&2; exit 1", Failed, "Cannot decrypt"},
		{"gcloud name", "gcp-sm://p/permission_denied_list", "gcloud", "echo 'ERROR: NOT_FOUND: Secret [permission_denied_list] not found' >&2; exit 1", NotFound, "no such secret"},
		{"several lines", "vault://s/a#k", "vault", "echo one; echo " + secret, BadValue, "several lines"},
		{"empty", "vault://s/a#k", "vault", "exit 0", BadValue, "empty"},
		{"silent failure", "vault://s/a#k", "vault", "exit 7", Failed, "exit status 7"},
		{"huge", "vault://s/a#k", "vault", "/usr/bin/head -c 3000000 /dev/zero", BadValue, "too large"},
		{"not installed", "vault://s/a#k", "other", "", NotInstalled, "vault or bao"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _ := tool(t, c.bin, c.script)
			v, err := read(o, c.ref)
			var e *Error
			if v != "" || !errors.As(err, &e) || e.Kind != c.kind || !strings.Contains(e.Msg, c.says) {
				t.Fatalf("%q, %v", v, err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("the error shows the value")
			}
		})
	}
}

func TestErrorTextIsSafe(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "hvs-stand-in-0123456789")
	o, _ := tool(t, "vault", "echo "+secret+`; printf 'odd \033[31merror\033[0m\007 with `+secret+` and %s\n\n' "$VAULT_TOKEN" >&2; /usr/bin/head -c 5000 /dev/zero | /usr/bin/tr '\0' x >&2; exit 1`)
	_, err := read(o, "vault://s/a#k")
	m := err.Error()
	if strings.Contains(m, secret) || strings.Contains(m, "hvs-") || strings.ContainsAny(m, "\x1b\a\n") || len(m) > 300 || !strings.HasPrefix(m, "odd error with [REDACTED") {
		t.Fatalf("%q", m)
	}
}

func TestHangingToolIsStoppedAndAskedOnce(t *testing.T) {
	o, _ := tool(t, "vault", "echo x >> \"$HOME/runs\"; /bin/sleep 30 & /bin/sleep 30")
	t.Setenv("HOME", o.Home)
	o.Timeout = 2 * time.Second // the first start of a new script can be slow
	s, _ := Parse("vault://s/a#k")
	b := NewBackend(s, map[string]string{"A": "vault://s/a#k", "B": "vault://s/b#k"}, o)
	start := time.Now()
	for _, n := range []string{"A", "B"} {
		if _, err := b.Get(n); !Passing(err) || !strings.Contains(err.Error(), "did not answer") {
			t.Fatal(err)
		}
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("took", time.Since(start))
	}
	if runs, _ := os.ReadFile(filepath.Join(o.Home, "runs")); string(runs) != "x\n" {
		t.Fatalf("started %q times", runs)
	}
}

// One secret out of reach says nothing about the others.
func TestOneForbiddenSecretDoesNotHideOthers(t *testing.T) {
	o, _ := tool(t, "vault", `case "$4" in s/no) echo 'Code: 403. Errors: * permission denied' >&2; exit 2;; s/gone) echo 'No value found at s/gone' >&2; exit 2;; esac; echo `+secret)
	b := NewBackend(ByID("vault"), map[string]string{"NO": "vault://s/no#k", "GONE": "vault://s/gone#k", "YES": "vault://s/yes#k"}, o)
	for _, n := range []string{"NO", "GONE", "NO"} {
		if _, err := b.Get(n); err == nil || Passing(err) {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if v, err := b.Get("YES"); v != secret {
		t.Fatal(err)
	}
}

// A region or vault that does not answer is not asked again; others are.
func TestHangingPlaceDoesNotHideOthers(t *testing.T) {
	o, _ := tool(t, "az", `[ "$5" = slow ] && /bin/sleep 30; echo '{"value":"`+secret+`"}'`)
	o.Timeout = 2 * time.Second
	b := NewBackend(ByID("azure-kv"), map[string]string{"A": "azure-kv://slow/x", "B": "azure-kv://fine/x"}, o)
	if _, err := b.Get("A"); !Passing(err) {
		t.Fatal(err)
	}
	if v, err := b.Get("B"); v != secret {
		t.Fatal(err)
	}
}

func TestLingeringHelperDoesNotHang(t *testing.T) {
	o, _ := tool(t, "op", "/bin/sleep 20 & printf %s "+secret)
	start := time.Now()
	v, err := read(o, "op://a/b/c")
	if v != secret || err != nil || time.Since(start) > 8*time.Second {
		t.Fatal(v != "", err, time.Since(start))
	}
}

func TestToolSeesOnlyWhatItNeeds(t *testing.T) {
	for k, v := range map[string]string{"GITHUB_TOKEN": "x", "AWS_SECRET_ACCESS_KEY": "x", "VAULT_ADDR": "https://v", "VAULT_TOKEN": "mine", "VAULT_FORMAT": "json",
		"VAULT_NAMESPACE": "injected", "OCLUSO_INJECTED": "GITHUB_TOKEN,VAULT_NAMESPACE"} {
		t.Setenv(k, v)
	}
	o, _ := tool(t, "vault", `[ -z "$GITHUB_TOKEN$AWS_SECRET_ACCESS_KEY$VAULT_FORMAT$VAULT_NAMESPACE" ] && [ "$VAULT_TOKEN" = mine ] && [ "$VAULT_ADDR" = https://v ] && [ "$OCLUSO_NO_INJECT" = 1 ] && pwd -P`)
	home, _ := filepath.EvalSymlinks(o.Home)
	if v, err := read(o, "vault://s/a#k"); v != home {
		t.Fatalf("ran in %q: %v", v, err)
	}
}

func TestProfileInReferenceWins(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "x")
	t.Setenv("AWS_PROFILE", "other")
	out := `printf '{"SecretString":"%s"}' "got-$AWS_PROFILE$AWS_ACCESS_KEY_ID"`
	o, _ := tool(t, "aws", out)
	if v, _ := read(o, "aws-sm://a?profile=work"); v != "got-" {
		t.Fatal(v)
	}
	if v, _ := read(o, "aws-sm://a"); v != "got-otherx" {
		t.Fatal(v)
	}
}

func TestShimsAndRelativeFoldersAreSkipped(t *testing.T) {
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "vault"), []byte("#!/bin/sh\necho wrong\n"), 0o755)
	o, _ := tool(t, "vault", "echo right")
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(bad, link)
	o.ShimDir = bad
	t.Chdir(bad)
	t.Setenv("PATH", strings.Join([]string{".", "", bad, link, os.Getenv("PATH")}, ":"))
	if v, err := read(o, "vault://s/a#k"); v != "right" {
		t.Fatal(v, err)
	}
}

func TestOlderInfisical(t *testing.T) {
	o, argv := tool(t, "infisical", `[ "$1" = secrets ] || { echo 'Error: unknown command "secrets-manager" for "infisical"' >&2; exit 1; }; echo `+secret)
	if v, err := read(o, "infisical://p/e/X"); v != secret || !strings.HasPrefix(argv(), "secrets|get|X|") {
		t.Fatal(err, argv())
	}
}

func TestReadOnly(t *testing.T) {
	s := ByID("vault")
	b := NewBackend(s, map[string]string{"OTHER": "op://a/b/c"}, Options{})
	if b.Set("A", "x") == nil || b.Delete("A") != nil {
		t.Fatal("set or delete")
	}
	for _, n := range []string{"A", "OTHER"} { // no reference, or one for another manager
		if _, err := b.Get(n); err == nil || !strings.Contains(err.Error(), "ocluso edit "+n+" --from") {
			t.Fatal(err)
		}
	}
}

func TestParseAzureToken(t *testing.T) {
	for ref, want := range map[string]string{
		"arm":                           "account get-access-token --resource-type arm --output json --only-show-errors",
		"storage?tenant=t1":             "account get-access-token --scope https://storage.azure.com/.default --tenant t1 --output json --only-show-errors",
		"management.azure.com":          "account get-access-token --scope https://management.azure.com/.default --output json --only-show-errors",
		"graph?subscription=s&tenant=t": "account get-access-token --resource-type ms-graph --subscription s --tenant t --output json --only-show-errors",
	} {
		c, err := parseAzureToken(ref)
		if err != nil || strings.Join(c.args, " ") != want {
			t.Errorf("%s: %v %v", ref, c, err)
			continue
		}
		if v, err := c.value([]byte(`{"accessToken":"eyJx","expires_on":1}`)); v != "eyJx" || err != nil {
			t.Errorf("%s: %q %v", ref, v, err)
		}
	}
	for _, bad := range []string{"", "nothing", "arm?region=x", "arm?tenant=a&tenant=b", "arm?tenant=a b", "https://x.example", "../x"} {
		if _, err := parseAzureToken(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}
