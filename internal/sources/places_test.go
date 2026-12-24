package sources

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// found shows the result of FindAt as lines: NAME=reference, NAME? for an
// unclear one, NAME- for a missing one.
func found(m *Matches) string {
	var out []string
	for _, x := range m.Found {
		out = append(out, x.Name+"="+x.Ref)
	}
	for n, l := range m.Ambiguous {
		out = append(out, fmt.Sprintf("%s?%d", n, len(l)))
	}
	for _, n := range m.Missing {
		out = append(out, n+"-")
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func TestFindAt(t *testing.T) {
	for _, c := range []struct{ name, bin, script, place, wanted, want, ran string }{
		{"vault", "vault", `case "$2 $4" in
"get secret/team") echo '{"data":{"data":{"STRIPE_KEY":"hidden-1","note":""},"metadata":{"version":3}}}';;
"list secret/team") echo '["github","db","old/"]';;
"get secret/team/github") echo '{"data":{"data":{"token":"hidden-2","user":"me"},"metadata":{}}}';;
"get secret/team/db") echo '{"data":{"password":"hidden-3","port":5432,"tls":{"ca":"x"}}}';;
esac`, "vault://secret/team", "STRIPE_KEY GITHUB_TOKEN DB_PASSWORD DB_TLS GITHUB OTHER",
			"DB_PASSWORD=vault://secret/team/db#password\nDB_TLS-\nGITHUB?2\nGITHUB_TOKEN=vault://secret/team/github#token\nOTHER-\nSTRIPE_KEY=vault://secret/team#STRIPE_KEY",
			"kv|list|-format=json|secret/team"},
		{"vault, a folder only", "vault", `case "$2 $4" in
"get secret/team") echo "No value found at secret/data/team" >&2; exit 2;;
"list secret/team") echo '["stripe"]';;
"get secret/team/stripe") echo '{"data":{"data":{"key":"hidden-1"},"metadata":{}}}';;
esac`, "vault://secret/team", "STRIPE_KEY STRIPE", "STRIPE=vault://secret/team/stripe#key\nSTRIPE_KEY=vault://secret/team/stripe#key", ""},
		{"aws secrets manager", "aws", `case "$2" in
list-secrets) echo '{"SecretList":[{"Name":"team/prod"},{"Name":"team/prod/STRIPE_KEY"},{"Name":"team/prod/db-password"}]}';;
get-secret-value) echo '{"SecretString":"{\"GITHUB_TOKEN\":\"hidden-1\",\"port\":1}"}';;
esac`, "aws-sm://team/prod?region=eu-west-1", "STRIPE_KEY DB_PASSWORD GITHUB_TOKEN OTHER",
			"DB_PASSWORD=aws-sm://team/prod/db-password?region=eu-west-1\nGITHUB_TOKEN=aws-sm://team/prod#GITHUB_TOKEN?region=eu-west-1\nOTHER-\nSTRIPE_KEY=aws-sm://team/prod/STRIPE_KEY?region=eu-west-1",
			`secretsmanager|list-secrets|--filters|[{"Key":"name","Values":["team/prod"]}]|--max-items|500|--output|json|--region|eu-west-1`},
		{"aws parameter store", "aws", `echo '{"Parameters":[{"Name":"/team/prod/STRIPE_KEY","Type":"SecureString"},{"Name":"/team/prod/db.password"}]}'`,
			"aws-ssm://team/prod?profile=work", "STRIPE_KEY DB_PASSWORD", "DB_PASSWORD-\nSTRIPE_KEY=aws-ssm://team/prod/STRIPE_KEY?profile=work",
			`ssm|describe-parameters|--parameter-filters|[{"Key":"Path","Option":"OneLevel","Values":["/team/prod"]}]|--max-items|500|--output|json|--profile|work`},
		{"google", "gcloud", `printf 'projects/123/secrets/stripe-key\nprojects/123/secrets/DB_PASSWORD\n'`, "gcp-sm://my-project", "STRIPE_KEY DB_PASSWORD OTHER",
			"DB_PASSWORD=gcp-sm://my-project/DB_PASSWORD\nOTHER-\nSTRIPE_KEY=gcp-sm://my-project/stripe-key", "secrets|list|--project=my-project|--format=value(name)|--limit=500|--quiet"},
		{"azure", "az", `echo '["STRIPE-KEY","db-password"]'`, "azure-kv://my-vault", "STRIPE_KEY DB_PASSWORD OTHER",
			"DB_PASSWORD=azure-kv://my-vault/db-password\nOTHER-\nSTRIPE_KEY=azure-kv://my-vault/STRIPE-KEY", "keyvault|secret|list|--vault-name|my-vault|--query|[].name|--output|json|--only-show-errors"},
		{"doppler, a list", "doppler", `echo '["STRIPE_KEY","DOPPLER_PROJECT"]'`, "doppler://backend/prd", "STRIPE_KEY DOPPLER_PROJECT",
			"DOPPLER_PROJECT-\nSTRIPE_KEY=doppler://backend/prd/STRIPE_KEY", "secrets|--only-names|--json|--project|backend|--config|prd"},
		{"doppler, an object", "doppler", `echo '{"STRIPE_KEY":{},"DOPPLER_CONFIG":{}}'`, "doppler://backend/prd", "STRIPE_KEY", "STRIPE_KEY=doppler://backend/prd/STRIPE_KEY", ""},
		{"infisical", "infisical", `echo '[{"secretKey":"STRIPE_KEY","secretValue":"hidden-1"},{"secretKey":"DB_PASSWORD","secretValue":"hidden-2"}]'`, "infisical://PROJ/prod/backend", "STRIPE_KEY OTHER",
			"OTHER-\nSTRIPE_KEY=infisical://PROJ/prod/backend/STRIPE_KEY", "secrets-manager|secrets|--projectId|PROJ|--env|prod|--path|/backend|--output|json|--silent"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, calls, _, _ := keeper(t, c.bin, c.script)
			m, err := FindAt(c.place, strings.Fields(c.wanted), o)
			if err != nil {
				t.Fatal(err)
			}
			if got := found(m); got != c.want {
				t.Errorf("found\n%s\nwant\n%s", got, c.want)
			}
			if c.ran != "" && !contains(calls(), c.ran) {
				t.Errorf("ran\n  %s\nwant a call\n  %s", strings.Join(calls(), "\n  "), c.ran)
			}
			if s := fmt.Sprintf("%+v", m); strings.Contains(s, "hidden-") {
				t.Errorf("a value came back: %s", s)
			}
			for _, x := range m.Found {
				if _, err := Parse(x.Ref); err != nil {
					t.Errorf("%s: %v", x.Ref, err)
				}
			}
		})
	}
}

func TestFindAtFailures(t *testing.T) {
	for _, c := range []struct{ name, bin, script, place, kind string }{
		{"vault, nothing there", "vault", `[ "$2" = list ] && { echo '{}'; exit 2; }; echo "No value found at secret/data/team" >&2; exit 2`, "vault://secret/team", NotFound},
		{"vault, no such mount", "vault", `echo 'Error making API request. URL: GET http://127.0.0.1:8200/v1/sys/internal/ui/mounts/nomount/team Code: 403. Errors: * preflight capability check returned 403, please ensure client'"'"'s policies grant access to path "nomount/team/"' >&2; exit 2`, "vault://nomount/team", Forbidden},
		{"vault, signed out", "vault", `echo "Error: missing client token" >&2; exit 2`, "vault://secret/team", SignedOut},
		{"aws, not allowed", "aws", `echo "An error occurred (AccessDeniedException) when calling the ListSecrets operation: not authorized" >&2; exit 254`, "aws-sm://team", Forbidden},
		{"google, signed out", "gcloud", `echo "ERROR: (gcloud.secrets.list) You do not currently have an active account selected." >&2; exit 1`, "gcp-sm://my-project", SignedOut},
		{"doppler, no tool", "other", ``, "doppler://backend/prd", NotInstalled},
		{"azure, odd answer", "az", `echo 'not json'`, "azure-kv://my-vault", Failed},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, _, _, _ := keeper(t, c.bin, c.script)
			if _, err := FindAt(c.place, []string{"A"}, o); kindOf(err) != c.kind {
				t.Fatal(err)
			}
		})
	}
}

func TestVaultSecretThatCannotBeReadIsNamed(t *testing.T) {
	o, _, _, _ := keeper(t, "vault", `case "$2 $4" in
"get secret/team") echo "No value found at secret/data/team" >&2; exit 2;;
"list secret/team") echo '["open","closed"]';;
"get secret/team/open") echo '{"data":{"data":{"key":"hidden-1"},"metadata":{}}}';;
*) echo "permission denied" >&2; exit 2;;
esac`)
	m, err := FindAt("vault://secret/team", []string{"OPEN_KEY", "CLOSED_KEY"}, o)
	if err != nil || found(m) != "CLOSED_KEY-\nOPEN_KEY=vault://secret/team/open#key" || strings.Join(m.Unread, ",") != "closed" {
		t.Fatalf("%v %s %v", err, found(m), m.Unread)
	}
}

func TestChild(t *testing.T) {
	for _, c := range []struct{ place, name, want string }{
		{"vault://secret/team", "GITHUB_TOKEN", "vault://secret/team/GITHUB_TOKEN#value"},
		{"vault://secret", "npm.token", "vault://secret/npm.token#value"},
		{"aws-sm://team/prod?region=eu-west-1&profile=work", "GITHUB_TOKEN", "aws-sm://team/prod/GITHUB_TOKEN?region=eu-west-1&profile=work"},
		{"aws-ssm://team/prod", "GITHUB_TOKEN", "aws-ssm://team/prod/GITHUB_TOKEN"},
		{"aws-ssm:///team", "GITHUB_TOKEN", "aws-ssm://team/GITHUB_TOKEN"},
		{"gcp-sm://my-project", "GITHUB_TOKEN", "gcp-sm://my-project/GITHUB_TOKEN"},
		{"gcp-sm://my-project", "npm.token", ""},
		{"azure-kv://my-vault", "GITHUB_TOKEN", "azure-kv://my-vault/GITHUB-TOKEN"},
		{"azure-kv://my-vault", "_x", ""},
		{"doppler://backend/prd", "GITHUB_TOKEN", "doppler://backend/prd/GITHUB_TOKEN"},
		{"doppler://backend/prd", "github-token", ""},
		{"infisical://PROJ/prod", "GITHUB_TOKEN", "infisical://PROJ/prod/GITHUB_TOKEN"},
		{"infisical://PROJ/prod/backend/api", "GITHUB_TOKEN", "infisical://PROJ/prod/backend/api/GITHUB_TOKEN"},
		{"vault://secret/team", "a/b", ""},
		{"vault://secret/team", "-x", ""},
		{"vault://secret/team", "a#b", ""},
		{"aws-sm://team", "a?profile=x", ""},
	} {
		got, err := Child(c.place, c.name)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%s + %s: %q %v", c.place, c.name, got, err)
		}
	}
}

func TestOddPlacesAreRejected(t *testing.T) {
	for _, p := range []string{"", "team", "nope://x", "op://Private", "bw://x", "github-app://1/K/o", "gcloud://active",
		"vault://", "vault://-x", "vault://a/../b", "vault://a b", "vault://a/$(id)", "vault://a/b#c", "vault://a//b", "vault://a/b/", "vault://a\nb",
		"aws-sm://", "aws-sm://team/", "aws-sm://team?x=1", "aws-sm://team?region=", "aws-sm://te\"am", "aws-sm://team,x", "aws-sm://-team",
		"aws-ssm://", "aws-ssm://a//b", "aws-ssm://a/", "aws-ssm://a:1", "aws-ssm://a\"b", "aws-ssm://a?region=EU",
		"gcp-sm://", "gcp-sm://a/b", "gcp-sm://A", "gcp-sm://-a", "azure-kv://", "azure-kv://a/b", "azure-kv://a_b", "azure-kv://-a",
		"doppler://", "doppler://a", "doppler://a/b/c", "doppler://a/-b", "infisical://", "infisical://a", "infisical://a/b/../c", "infisical://a/-b",
		"vault://" + strings.Repeat("a/", 70) + "b", "aws-sm://" + strings.Repeat("a", 600),
	} {
		if s, err := At(p); err == nil {
			t.Errorf("accepted %q for %s", p, s.Name)
		}
	}
	for _, s := range All {
		if ex := PlaceExamples[s.ID]; (ex != "") != (places[s.ID] != nil) || (ex != "") != s.Writes() {
			t.Errorf("%s: example %q, place %v, writes %v", s.ID, ex, places[s.ID] != nil, s.Writes())
		}
		if ex := PlaceExamples[s.ID]; ex != "" {
			if got, err := At(ex); err != nil || got != s {
				t.Errorf("%s: %v", ex, err)
			}
		}
	}
}
