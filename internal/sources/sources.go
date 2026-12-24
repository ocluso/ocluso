// Package sources reads keys that live in another secret manager. Ocluso keeps
// only a reference, such as vault://secret/api#token, and asks that manager's
// own command-line tool for the value each time a command needs it. Nothing is
// stored or cached.
//
// A reference is typed by the user, never taken from a repository. It is still
// parsed strictly, on every read, and reaches the tool as separate arguments.
package sources

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Source is one secret manager.
type Source struct {
	ID      string // the reference's scheme, and the token's Store
	Name    string
	Example string
	SignIn  string // what the user types to sign in
	// Fresh: every read makes a new, short-lived key. Only a person may name
	// one of these; in a repository's file it is ordinary text.
	Fresh bool
	mint  bool // made by Options.Mint, not by a tool

	bins    []string // the tool, in order of preference
	timeout time.Duration
	keepTTY bool     // see run
	env     []string // the tool's own variables; NAME* is a prefix, !NAME is left out
	setEnv  []string // NAME=value, always given to the tool
	parse   func(rest string) (*call, error)

	// Texts in the tool's error output, in lower case. Only used to give a
	// clearer message: anything else is shown as the tool wrote it. They are
	// tried in this order, so a hint to sign in does not hide the real reason.
	noField, missing, forbidden, signedOut, vague []string // vague: probably missing
}

// call is one parsed reference: what to run and how to read the answer.
type call struct {
	args   []string
	old    []string // arguments for versions that do not know args
	drop   []string // variables that would override the reference
	signIn string   // more exact than Source.SignIn
	place  string   // what can be out of reach by itself: a region, a vault's host
	value  func(out []byte) (string, error)
	// none, if set, is asked when the tool fails: whether its answer means
	// that nothing is there, though it says so in no words.
	none func(out []byte, stderr string) bool
}

// Kinds of Error.
const (
	NotInstalled = "not_installed"
	SignedOut    = "signed_out"
	TimedOut     = "timed_out"
	Forbidden    = "forbidden" // signed in, but not allowed to read this one
	NotFound     = "not_found"
	NoField      = "no_field"
	BadValue     = "bad_value"
	Failed       = "failed"
)

// Error says why a value could not be read. It never contains the value.
type Error struct{ Kind, Msg string }

func (e *Error) Error() string { return e.Msg }

// Passing reports whether the key itself may be fine: the user only has to
// sign in, install the tool or try again.
func Passing(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.Kind == NotInstalled || e.Kind == SignedOut || e.Kind == TimedOut)
}

func raw(out []byte) (string, error) { return string(out), nil }

const (
	usual  = 30 * time.Second
	person = 60 * time.Second // someone has to notice a prompt and approve it
)

var awsEnv = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_CREDENTIAL_EXPIRATION",
	"AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_DEFAULT_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CA_BUNDLE",
	"AWS_DATA_PATH", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ENDPOINT_URL*", "AWS_USE_*", "AWS_STS_REGIONAL_ENDPOINTS",
	"AWS_MAX_ATTEMPTS", "AWS_RETRY_MODE", "AWS_EC2_METADATA_*", "AWS_METADATA_*", "AWS_CONTAINER_*", "AWS_VAULT", "AWS_VAULT_*"}

var awsSignedOut = []string{"error loading sso token", "retrieving token from sso", "token has expired", "sso session associated with this profile",
	"expiredtoken", "the security token included in the request is", "unable to locate credentials", "invalidclienttokenid", "unrecognizedclient",
	"refresh failed", "aws sso login", "aws login", "enter mfa code"}

var awsForbidden = []string{"(accessdenied", "(unauthorizedoperation)", "is not authorized to perform"}

// All lists the managers, in the order shown to the user. The links are the
// official pages that document each command.
var All = []*Source{
	{
		// https://www.1password.dev/cli/reference/commands/read/
		// https://www.1password.dev/cli/secret-reference-syntax/
		ID: "op", Name: "1Password", Example: "op://Private/GitHub/token", SignIn: "op signin",
		bins: []string{"op"}, timeout: person, keepTTY: true,
		env: []string{"OP_*", "!OP_FORMAT", "!OP_DEBUG"}, parse: parseOP,
		signedOut: []string{"signed in", "sign in", "signin", "session expired", "authorization prompt dismissed", "authorization timeout", "no accounts configured",
			"connecting to desktop app", "cannot connect to 1password app", "lostconnectiontoapp", "connectionreset", "account is locked"},
		noField:   []string{"does not have a field", "could not find field", "isn't a field"},
		missing:   []string{"isn't an item", "isn't a vault", "could not find item", "could not find vault", "no item found"},
		forbidden: []string{"(403)", "403 forbidden", "have permission", "have the required permission"},
		vague:     []string{"not found", "no item"},
	},
	{
		// https://developer.hashicorp.com/vault/docs/commands/kv/get
		// https://openbao.org/docs/commands/kv/get/
		ID: "vault", Name: "HashiCorp Vault", Example: "vault://secret/github#token", SignIn: "vault login",
		bins: []string{"vault", "bao"}, timeout: usual,
		env: []string{"VAULT_*", "!VAULT_FORMAT", "!VAULT_WRAP_TTL", "BAO_*", "!BAO_FORMAT", "!BAO_WRAP_TTL"}, parse: parseVault,
		// An ended session is also "permission denied", but Vault adds "invalid
		// token". OpenBao and older versions don't, so the message covers both.
		signedOut: []string{"missing client token", "invalid token", "token expired"},
		vague:     []string{"permission denied"},
		noField:   []string{"not present in secret"},
		// "No data found": the secret was deleted and can still be restored.
		missing: []string{"no value found", "no data found", "no secret engine mount", "no handler for route"},
	},
	{
		// https://docs.aws.amazon.com/cli/latest/reference/secretsmanager/get-secret-value.html
		ID: "aws-sm", Name: "AWS Secrets Manager", Example: "aws-sm://prod/github#token?region=eu-west-1&profile=work", SignIn: "aws sso login",
		bins: []string{"aws"}, timeout: usual, env: awsEnv, parse: parseAWSSecret,
		signedOut: awsSignedOut, missing: []string{"(resourcenotfoundexception)"}, forbidden: awsForbidden,
	},
	{
		// https://docs.aws.amazon.com/cli/latest/reference/ssm/get-parameter.html
		ID: "aws-ssm", Name: "AWS Parameter Store", Example: "aws-ssm://prod/github/token?region=eu-west-1", SignIn: "aws sso login",
		bins: []string{"aws"}, timeout: usual, env: awsEnv, parse: parseSSM,
		signedOut: awsSignedOut, missing: []string{"(parameternotfound)", "(parameterversionnotfound)"}, forbidden: awsForbidden,
	},
	{
		// https://docs.cloud.google.com/sdk/gcloud/reference/secrets/versions/access
		ID: "gcp-sm", Name: "Google Secret Manager", Example: "gcp-sm://my-project/github-token/latest", SignIn: "gcloud auth login",
		bins: []string{"gcloud"}, timeout: usual, env: []string{"CLOUDSDK_*", "!CLOUDSDK_CORE_VERBOSITY", "!CLOUDSDK_CORE_LOG_HTTP"}, parse: parseGCP,
		signedOut: []string{"gcloud auth login", "not currently have an active account", "reauthentication", "invalid_grant", "unauthenticated"},
		missing:   []string{"not_found:"}, forbidden: []string{"permission_denied"}, vague: []string{"not_found", "not found"},
	},
	{
		// https://learn.microsoft.com/en-us/cli/azure/keyvault/secret#az-keyvault-secret-show
		ID: "azure-kv", Name: "Azure Key Vault", Example: "azure-kv://my-vault/github-token", SignIn: "az login",
		bins: []string{"az"}, timeout: usual, env: []string{"AZURE_CONFIG_DIR", "AZURE_EXTENSION_DIR", "AZURE_CORE_*", "!AZURE_CORE_OUTPUT", "AZURE_CLI_*", "AZURE_CLOUD_NAME"},
		parse:     parseAzure,
		signedOut: []string{"az login", "aadsts", "no subscription found"}, missing: []string{"(secretnotfound)", "was not found in this key vault"},
		forbidden: []string{"(forbidden)", "forbiddenbyrbac", "forbiddenbypolicy", "forbiddenbyfirewall", "does not have secrets get permission"},
	},
	{
		// https://bitwarden.com/help/cli/#get
		ID: "bw", Name: "Bitwarden", Example: "bw://GitHub/password", SignIn: "bw login, or bw unlock and then set BW_SESSION as it says",
		bins: []string{"bw"}, timeout: usual, env: []string{"BW_SESSION", "BITWARDENCLI_APPDATA_DIR"}, parse: parseBW,
		signedOut: []string{"not logged in", "vault is locked", "master password", "session key"}, vague: []string{"not found"}, forbidden: []string{"restricted by organizational policy"},
	},
	{
		// https://docs.doppler.com/docs/accessing-secrets
		// https://github.com/DopplerHQ/cli/blob/master/pkg/cmd/secrets.go (its options)
		ID: "doppler", Name: "Doppler", Example: "doppler://backend/prd/GITHUB_TOKEN", SignIn: "doppler login",
		bins: []string{"doppler"}, timeout: usual, env: []string{"DOPPLER_*"}, parse: parseDoppler,
		signedOut: []string{"doppler login", "must provide a token", "invalid auth token", "invalid service token", "token has expired"},
		missing:   []string{"could not find requested"}, forbidden: []string{"does not have access", "don't have access", "do not have access", "forbidden"}, vague: []string{"not found"},
	},
	{
		// https://infisical.com/docs/cli/reference-agents#secrets-manager-secrets-get
		ID: "infisical", Name: "Infisical", Example: "infisical://PROJECT-ID/prod/backend/GITHUB_TOKEN", SignIn: "infisical login",
		bins: []string{"infisical"}, timeout: usual, env: []string{"INFISICAL_*"}, parse: parseInfisical,
		signedOut: []string{"infisical login", "not logged in", "must be logged in", "login expired", "session has expired", "token expired", "status-code=401", "status code 401"},
		missing:   []string{"status-code=404", "status code 404"}, forbidden: []string{"status-code=403", "status code 403", "permissiondenied"}, vague: []string{"not found"},
	},
	{
		// Keeper Secrets Manager CLI (ksm), not Keeper Commander: ksm signs in with a
		// device profile, never with the master password. Keeper's own "notation":
		// https://docs.keeper.io/en/keeperpam/secrets-manager/about/keeper-notation
		// https://docs.keeper.io/en/keeperpam/secrets-manager/secrets-manager-command-line-interface/secret-command
		// The texts are from the CLI's and the Python SDK's source (github.com/Keeper-Security/secrets-manager:
		// secret.py get_via_notation, __init__.py, core.py get_notation_results). Errors come as "ksm had a problem: ...".
		// The CLI never asks for a password. Its notation takes a title too; only the UID is allowed here.
		ID: "keeper", Name: "Keeper", Example: "keeper://EG6KdJaaLG7esRZbMnfbFA/field/password", SignIn: "ksm profile init, with a one-time token from Keeper",
		bins: []string{"ksm"}, timeout: usual, env: []string{"KSM_*", "!KSM_TOKEN", "!KSM_CLI_TOKEN", "!KSM_DEBUG"}, parse: parseKeeper,
		signedOut: []string{"ini config might not be set", "cannot determine the active profile", "cannot locate one time token", "initialization failed", "clientkey' is missing", "appkey' is missing"},
		noField:   []string{"has no fields matching"},
		missing:   []string{"no records match"}, forbidden: []string{"access_denied"},
	},
	{
		// https://protonpass.github.io/pass-cli/commands/contents/secret-references (the reference)
		// https://protonpass.github.io/pass-cli/commands/contents/view (item view)
		// https://protonpass.github.io/pass-cli/get-started/configuration/ (variables, the key kept in the OS keyring)
		// The texts are from the CLI's source (github.com/protonpass/pass-cli: main.rs, item/view.rs,
		// secret_resolver.rs, features/keyring.rs): with a pass:// reference, view prints only the field's value.
		ID: "pass", Name: "Proton Pass", Example: "pass://AbCd1234Ef5678Gh/IjKl9012Mn3456Op/password", SignIn: "pass-cli login",
		bins: []string{"pass-cli"}, timeout: usual,
		env: []string{"PROTON_PASS_*", "!PROTON_PASS_PERSONAL_ACCESS_TOKEN", "!PROTON_PASS_EXTRA_PASSWORD", "!PROTON_PASS_EXTRA_PASSWORD_FILE",
			"!PROTON_PASS_SSH_KEY_PASSWORD", "!PROTON_PASS_SSH_KEY_PASSWORD_FILE"}, parse: parseProton,
		signedOut: []string{"requires an authenticated client", "session has been invalidated", "log in again", "could not get local key from keyring", "error accessing keyring"},
		noField:   []string{"field does not exist"}, missing: []string{"could not find item", "item not found", "no item found"},
	},
	{
		// https://cli.dashlane.com/personal/secrets/read (dl:// references, dcli read)
		// https://cli.dashlane.com/personal/authentication (the master password is kept in the OS keychain)
		// The texts are from the CLI's source (github.com/Dashlane/dashlane-cli: read.ts, vaultContent.ts,
		// keychainManager.ts, userPresenceVerification.ts, index.ts). When it needs the master password it asks
		// on the terminal; without one it fails, and "User presence" may open a Touch ID prompt.
		ID: "dl", Name: "Dashlane", Example: "dl://3a1f6b2c-0d4e-4f5a-9b8c-7d6e5f4a3b2c/password", SignIn: "dcli sync",
		bins: []string{"dcli"}, timeout: usual, env: []string{"DASHLANE_*", "!DASHLANE_MASTER_PASSWORD"}, parse: parseDashlane,
		signedOut: []string{"user force closed", "user presence verification failed", "touch id verification failed", "master password", "unable to reach os keychain"},
		noField:   []string{"no matching field found"}, missing: []string{"no matching item found"},
	},
	{
		// https://lastpass.github.io/lastpass-cli/lpass.1.html (show, UNIQUEID, LPASS_DISABLE_PINENTRY)
		// The texts are from the CLI's source (github.com/lastpass/lastpass-cli: cmd.c init_all, cmd-show.c,
		// password.c, agent.c). Without its agent holding the key, lpass asks for the master password; it is
		// told not to use pinentry, and has no input, so it fails instead.
		ID: "lastpass", Name: "LastPass", Example: "lastpass://1234567890/password", SignIn: "lpass login EMAIL",
		bins: []string{"lpass"}, timeout: usual, env: []string{"LPASS_*", "!LPASS_ASKPASS", "!LPASS_DISABLE_PINENTRY", "!LPASS_PINENTRY"}, setEnv: []string{"LPASS_DISABLE_PINENTRY=1"}, parse: parseLastPass,
		signedOut: []string{"could not find decryption key", "could not find session", "perhaps you need to login", "master password"},
		noField:   []string{"could not find specified field"}, missing: []string{"could not find specified account"},
	},
	{
		// https://docs.cloud.google.com/sdk/gcloud/reference/auth/print-access-token
		ID: "gcloud", Name: "Google Cloud sign-in", Example: "gcloud://active", SignIn: "gcloud auth login", Fresh: true,
		bins: []string{"gcloud"}, timeout: usual, env: []string{"CLOUDSDK_*", "!CLOUDSDK_CORE_VERBOSITY", "!CLOUDSDK_CORE_LOG_HTTP", "!CLOUDSDK_AUTH_ACCESS_TOKEN"}, parse: parseGcloud,
		signedOut: []string{"gcloud auth login", "not currently have an active account", "reauthentication", "invalid_grant", "unauthenticated", "does not have any valid credentials"},
	},
	{
		// https://learn.microsoft.com/en-us/cli/azure/account#az-account-get-access-token
		// A token for scripts and REST calls, at most 60 minutes (az says). Terraform's
		// azurerm provider and az itself can't take one: they sign in themselves.
		ID: "azure", Name: "Azure sign-in", Example: "azure://arm", SignIn: "az login", Fresh: true,
		bins: []string{"az"}, timeout: usual, env: []string{"AZURE_CONFIG_DIR", "AZURE_EXTENSION_DIR", "AZURE_CORE_*", "!AZURE_CORE_OUTPUT", "AZURE_CLI_*", "AZURE_CLOUD_NAME"},
		parse:     parseAzureToken,
		signedOut: []string{"az login", "aadsts", "no subscription found", "please run 'az login'"},
	},
	{
		// https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app
		ID: "github-app", Name: "GitHub App", Example: "github-app://APP-ID/KEY/OWNER/REPO", Fresh: true, mint: true, parse: parseGitHubApp,
	},
}

// ByID returns the manager with this ID, or nil.
func ByID(id string) *Source {
	for _, s := range All {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// Parse checks a reference and returns the manager it points to. It is safe
// for text from a stranger: only plain ASCII of limited length gets through,
// and errors don't repeat it. It runs nothing.
func Parse(ref string) (*Source, error) {
	s, _, err := parse(ref)
	return s, err
}

func parse(ref string) (*Source, *call, error) {
	scheme, rest, ok := strings.Cut(ref, "://")
	s := ByID(scheme)
	if !ok || s == nil {
		return nil, nil, errors.New("that is not a reference ocluso knows; see the list: ocluso sources")
	}
	if len(ref) > 2500 {
		return nil, nil, errors.New("the reference is too long")
	}
	c, err := parsers[s.ID](rest)
	if err != nil {
		return nil, nil, fmt.Errorf("%s reference: %w (example: %s)", s.Name, err, s.Example)
	}
	if c.value == nil {
		c.value = raw
	}
	return s, c, nil
}

// parsers is filled from All in init, which avoids an initialisation cycle.
var parsers = map[string]func(string) (*call, error){}

func init() {
	for _, s := range All {
		parsers[s.ID] = s.parse
	}
}

// Every part starts with a letter, digit or underscore, so none can be taken
// for an option, a variable ($X), a file (@x, file://) or a parent folder.
var (
	wordRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:+=~-]*$`)
	spacedRe  = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9_.@:+ -]*[A-Za-z0-9_.@:+-])?$`)
	opRe      = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9_. -]*[A-Za-z0-9_.-])?$`)
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	awsNameRe = regexp.MustCompile(`^[A-Za-z0-9_/][A-Za-z0-9/_+=.@-]*$`)
	awsARNRe  = regexp.MustCompile(`^arn:aws[a-z-]*:(secretsmanager|ssm):([a-z0-9-]+):[0-9]{12}:(?:secret:|parameter/)[A-Za-z0-9/_+=.@-]+$`)
	ssmNameRe = regexp.MustCompile(`^/?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2,}(?:-[a-z0-9]+)+$`)
	profileRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+/-]*$`)
	projectRe = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9.-]*:)?[a-z0-9][a-z0-9-]*$`)
	plainRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
)

func parts(rest string, re *regexp.Regexp, min, max int) ([]string, error) {
	ps := strings.Split(rest, "/")
	if len(ps) < min || len(ps) > max {
		return nil, errors.New("it does not have the right number of parts")
	}
	for _, p := range ps {
		if !re.MatchString(p) {
			return nil, errors.New("a part is empty or has a character that is not allowed")
		}
	}
	return ps, nil
}

// cutField splits off #field, which may stand before or after a ?query.
func cutField(rest string) (base, field string, err error) {
	i := strings.IndexByte(rest, '#')
	if i < 0 {
		return rest, "", nil
	}
	base, field = rest[:i], rest[i+1:]
	if q := strings.IndexByte(field, '?'); q >= 0 {
		if strings.Contains(base, "?") {
			return "", "", errors.New("it has two ? parts")
		}
		base, field = base+field[q:], field[:q]
	}
	if !wordRe.MatchString(field) {
		return "", "", errors.New("the field after # is empty or has a character that is not allowed")
	}
	return base, field, nil
}

// parseGcloud: "active", or an account gcloud is signed in to.
func parseGcloud(rest string) (*call, error) {
	if !wordRe.MatchString(rest) {
		return nil, errors.New("it needs the account's email address, or active")
	}
	c := &call{args: []string{"auth", "print-access-token", "--quiet"}}
	if rest != "active" {
		c.args = append(c.args, rest)
	}
	return c, nil
}

// GitHubApp is a parsed github-app:// reference.
type GitHubApp struct{ App, Key, Owner, Repo string }

// ParseGitHubApp reads APP-ID/KEY/OWNER[/REPO]. KEY is a key file in ocluso.
func ParseGitHubApp(ref string) (g GitHubApp, err error) {
	ps, err := parts(strings.TrimPrefix(ref, "github-app://"), nameRe, 3, 4)
	if err != nil {
		return g, err
	}
	g = GitHubApp{App: ps[0], Key: ps[1], Owner: ps[2]}
	if len(ps) == 4 {
		g.Repo = ps[3]
	}
	return g, nil
}

func parseGitHubApp(rest string) (*call, error) {
	_, err := ParseGitHubApp(rest)
	return &call{}, err
}

func parseOP(rest string) (*call, error) {
	rest, account, err := opQuery(rest, true)
	if err != nil {
		return nil, err
	}
	path, _, _ := strings.Cut(rest, "?")
	if _, err := parts(path, opRe, 3, 4); err != nil {
		return nil, fmt.Errorf("%w; it needs vault/item/field, and for a name with other characters use its ID", err)
	}
	c := &call{args: []string{"read", "--no-newline", "op://" + rest}}
	if account != "" {
		c.args = append(c.args, "--account", account)
		c.signIn = "op signin --account " + account
	}
	return c, nil
}

func parseVault(rest string) (*call, error) {
	path, field, err := cutField(rest)
	if err != nil {
		return nil, err
	}
	if field == "" {
		return nil, errors.New("it needs #field at the end")
	}
	if _, err := parts(path, wordRe, 2, 64); err != nil {
		return nil, err
	}
	// Without -mount, Vault finds the mount itself, whether KV v1 or v2.
	return &call{args: []string{"kv", "get", "-field=" + field, path}}, nil
}

// awsCall adds ?region=&profile= and what both AWS stores share.
func awsCall(rest string, args func(name string) []string, pick func(out []byte) (string, error)) (*call, error) {
	base, field, err := cutField(rest)
	if err != nil {
		return nil, err
	}
	name, query, hasQuery := strings.Cut(base, "?")
	opt := map[string]string{}
	if hasQuery {
		for _, kv := range strings.Split(query, "&") {
			k, v, _ := strings.Cut(kv, "=")
			re := map[string]*regexp.Regexp{"region": regionRe, "profile": profileRe}[k]
			if re == nil || opt[k] != "" || !re.MatchString(v) {
				return nil, errors.New("after ? only region=… and profile=… are allowed, once each")
			}
			opt[k] = v
		}
	}
	a := args(name)
	if a == nil {
		return nil, errors.New("the name is empty or has a character that is not allowed")
	}
	if m := awsARNRe.FindStringSubmatch(name); m != nil && opt["region"] == "" {
		opt["region"] = m[2]
	}
	c := &call{args: append(a, "--output", "json"), value: func(out []byte) (string, error) {
		s, err := pick(out)
		if err != nil {
			return "", err
		}
		return jsonField(s, field)
	}}
	c.place = opt["region"]
	if r := opt["region"]; r != "" {
		c.args = append(c.args, "--region", r)
	}
	if p := opt["profile"]; p != "" {
		c.args = append(c.args, "--profile", p)
		c.signIn = "aws sso login --profile " + p
		c.drop = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE"}
	}
	return c, nil
}

func parseAWSSecret(rest string) (*call, error) {
	return awsCall(rest, func(n string) []string {
		if !smName(n) {
			return nil
		}
		return []string{"secretsmanager", "get-secret-value", "--secret-id", n}
	}, awsSecretString)
}

// smName reports whether n can name a secret in AWS Secrets Manager.
func smName(n string) bool {
	m := awsARNRe.FindStringSubmatch(n)
	return m != nil && m[1] == "secretsmanager" || awsNameRe.MatchString(n)
}

// awsSecretString reads the answer of get-secret-value.
func awsSecretString(out []byte) (string, error) {
	var r struct{ SecretString, SecretBinary *string }
	if json.Unmarshal(out, &r) != nil {
		return "", errUnexpected
	}
	if r.SecretString == nil && r.SecretBinary != nil {
		return "", &Error{BadValue, "it is a binary secret, and ocluso needs text"}
	}
	if r.SecretString == nil {
		return "", errUnexpected
	}
	return *r.SecretString, nil
}

func parseSSM(rest string) (*call, error) {
	return awsCall(rest, func(n string) []string {
		if n = ssmName(n); n == "" {
			return nil
		}
		return []string{"ssm", "get-parameter", "--with-decryption", "--name", n}
	}, ssmValue)
}

// ssmName returns n as AWS Parameter Store wants it, or "" if it can't name
// a parameter.
func ssmName(n string) string {
	if m := awsARNRe.FindStringSubmatch(n); m != nil && m[1] == "ssm" {
		return n
	}
	if !ssmNameRe.MatchString(n) {
		return ""
	}
	if strings.Contains(n, "/") && n[0] != '/' {
		n = "/" + n // AWS requires it as soon as there is a folder
	}
	return n
}

// ssmValue reads the answer of get-parameter.
func ssmValue(out []byte) (string, error) {
	var r struct{ Parameter struct{ Value *string } }
	if json.Unmarshal(out, &r) != nil || r.Parameter.Value == nil {
		return "", errUnexpected
	}
	return *r.Parameter.Value, nil
}

func parseGCP(rest string) (*call, error) {
	base, field, err := cutField(rest)
	if err != nil {
		return nil, err
	}
	ps := strings.Split(base, "/")
	if len(ps) == 2 {
		ps = append(ps, "latest")
	}
	if len(ps) != 3 || !projectRe.MatchString(ps[0]) || !nameRe.MatchString(ps[1]) || !nameRe.MatchString(ps[2]) {
		return nil, errors.New("it needs project/secret, and optionally /version")
	}
	// The payload as base64: plain output can change the bytes (see the docs).
	return &call{args: []string{"secrets", "versions", "access", ps[2], "--secret=" + ps[1], "--project=" + ps[0], "--format=get(payload.data)", "--quiet"},
		value: func(out []byte) (string, error) {
			s, err := gcpPayload(out)
			if err != nil {
				return "", err
			}
			return jsonField(s, field)
		}}, nil
}

// gcpPayload decodes what gcloud prints for get(payload.data).
func gcpPayload(out []byte) (string, error) {
	s := strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(strings.TrimSpace(string(out)))
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return "", errUnexpected
	}
	return string(b), nil
}

func parseAzure(rest string) (*call, error) {
	base, field, err := cutField(rest)
	if err != nil {
		return nil, err
	}
	ps, err := parts(base, plainRe, 2, 3)
	if err != nil {
		return nil, err
	}
	args := []string{"keyvault", "secret", "show", "--vault-name", ps[0], "--name", ps[1]}
	if len(ps) == 3 {
		args = append(args, "--version", ps[2])
	}
	return &call{place: ps[0], args: append(args, "--output", "json", "--only-show-errors"), value: func(out []byte) (string, error) {
		var r struct {
			Value *string `json:"value"`
		}
		if json.Unmarshal(out, &r) != nil || r.Value == nil {
			return "", errUnexpected
		}
		return jsonField(*r.Value, field)
	}}, nil
}

// azureResources are names for what an Azure token is for: those az knows by
// --resource-type, and a few more by their scope.
var azureResources = map[string][]string{
	"arm": {"--resource-type", "arm"}, "graph": {"--resource-type", "ms-graph"}, "batch": {"--resource-type", "batch"},
	"data-lake": {"--resource-type", "data-lake"}, "media": {"--resource-type", "media"}, "oss-rdbms": {"--resource-type", "oss-rdbms"},
	"storage": {"--scope", "https://storage.azure.com/.default"}, "keyvault": {"--scope", "https://vault.azure.net/.default"},
	"sql": {"--scope", "https://database.windows.net/.default"}, "devops": {"--scope", "499b84ac-1321-427f-aa17-267ca6975798/.default"},
}

var azureHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// parseAzureToken: azure://RESOURCE[?tenant=…&subscription=…], RESOURCE one
// of azureResources or a host (management.azure.com), for its .default scope.
func parseAzureToken(rest string) (*call, error) {
	name, query, hasQuery := strings.Cut(rest, "?")
	args, ok := azureResources[name]
	if !ok && azureHostRe.MatchString(name) {
		args, ok = []string{"--scope", "https://" + name + "/.default"}, true
	}
	if !ok {
		return nil, errors.New("it needs what the token is for: arm, graph, storage, keyvault, sql, devops, batch, data-lake, media, oss-rdbms, or a host such as management.azure.com")
	}
	args = append([]string{"account", "get-access-token"}, args...)
	if hasQuery {
		seen := map[string]bool{}
		for _, kv := range strings.Split(query, "&") {
			k, v, _ := strings.Cut(kv, "=")
			if k != "tenant" && k != "subscription" || seen[k] || !wordRe.MatchString(v) {
				return nil, errors.New("after ? only tenant=… and subscription=… are allowed, once each")
			}
			seen[k] = true
			args = append(args, "--"+k, v)
		}
	}
	return &call{args: append(args, "--output", "json", "--only-show-errors"), value: func(out []byte) (string, error) {
		var r struct {
			Token string `json:"accessToken"`
		}
		if json.Unmarshal(out, &r) != nil || r.Token == "" {
			return "", errUnexpected
		}
		return r.Token, nil
	}}, nil
}

func parseBW(rest string) (*call, error) {
	ps, err := parts(rest, spacedRe, 2, 2)
	if err != nil {
		return nil, fmt.Errorf("%w; it needs item/field, and for a name with other characters use the item's ID", err)
	}
	item, field := ps[0], ps[1]
	return &call{args: []string{"get", "item", item, "--nointeraction"}, value: func(out []byte) (string, error) {
		var r struct {
			ID, Name, Notes string
			Login           struct{ Username, Password string }
			Fields          []struct{ Name, Value string }
		}
		if json.Unmarshal(out, &r) != nil || r.ID == "" {
			return "", errUnexpected
		}
		// bw searches, so "api" also finds an item called "old-api".
		if r.Name != item && r.ID != item {
			return "", &Error{NotFound, "there is no item with exactly that name"}
		}
		v := map[string]string{"password": r.Login.Password, "username": r.Login.Username, "notes": r.Notes}[field]
		if v != "" {
			return v, nil
		}
		n := 0
		for _, f := range r.Fields {
			if f.Name == field {
				v = f.Value
				n++
			}
		}
		if n > 1 {
			return "", &Error{NoField, "the item has several fields with that name; rename one"}
		}
		if v == "" {
			return "", &Error{NoField, "the item has no such field, or it is empty (use password, username, notes or the name of a custom field)"}
		}
		return v, nil
	}}, nil
}

func parseDoppler(rest string) (*call, error) {
	ps, err := parts(rest, nameRe, 3, 3)
	if err != nil {
		return nil, err
	}
	return &call{args: []string{"secrets", "get", ps[2], "--plain", "--project", ps[0], "--config", ps[1]}}, nil
}

func parseInfisical(rest string) (*call, error) {
	ps, err := parts(rest, nameRe, 3, 32)
	if err != nil {
		return nil, err
	}
	last := len(ps) - 1
	args := []string{"secrets", "get", ps[last], "--projectId", ps[0], "--env", ps[1], "--path", "/" + strings.Join(ps[2:last], "/"), "--plain", "--silent"}
	return &call{args: append([]string{"secrets-manager"}, args...), old: args, value: func(out []byte) (string, error) {
		// A missing secret is not an error to this tool.
		if s := strings.TrimSpace(string(out)); s == "" || s == "*not found*" {
			return "", &Error{NotFound, "there is no such secret, or it is empty"}
		}
		return string(out), nil
	}}, nil
}

var (
	keeperUIDRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	keeperKindRe = regexp.MustCompile(`^(?:field|custom_field)$`)
	protonRe     = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9_.@:+ =-]*[A-Za-z0-9_.@:+=-])?$`)
	protonIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-](?:[A-Za-z0-9_.@:+ =-]*[A-Za-z0-9_.@:+=-])?$`) // IDs are base64 and may start with -
	uuidRe       = regexp.MustCompile(`^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)
	fieldRe      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)
	lastPassIDRe = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// parseKeeper: Keeper's notation, keeper://RECORD-UID/field/LABEL. Only the
// record's UID (a title can match several records), only field and
// custom_field, and no [index] part.
func parseKeeper(rest string) (*call, error) {
	ps := strings.Split(rest, "/")
	if len(ps) != 3 || !keeperUIDRe.MatchString(ps[0]) || !keeperKindRe.MatchString(ps[1]) || !spacedRe.MatchString(ps[2]) {
		return nil, errors.New("it needs the record's UID, then field/NAME or custom_field/NAME")
	}
	return &call{args: []string{"secret", "notation", "keeper://" + rest}}, nil
}

// parseProton: Proton's own reference, pass://SHARE/ITEM/FIELD. Names work
// too, but an ID always means one thing. Not the ?totp= part.
func parseProton(rest string) (*call, error) {
	ps := strings.Split(rest, "/")
	if len(ps) != 3 || !protonIDRe.MatchString(ps[0]) || !protonIDRe.MatchString(ps[1]) || !protonRe.MatchString(ps[2]) {
		return nil, errors.New("it needs vault/item/field, like the IDs from pass-cli vault list and item list; IDs are better than names")
	}
	return &call{args: []string{"item", "view", "pass://" + rest}}, nil
}

// parseDashlane: Dashlane's reference, dl://ID/field. A title may match
// several secrets and "the first match is loaded", so only the ID.
func parseDashlane(rest string) (*call, error) {
	ps := strings.Split(rest, "/")
	if len(ps) != 2 || !uuidRe.MatchString(ps[0]) || !fieldRe.MatchString(ps[1]) {
		return nil, errors.New("it needs the item's ID (without the {}) and the field, like password; Dashlane says to find the ID in the output of: dcli password TITLE -o json (run it yourself: it shows the password)")
	}
	return &call{args: []string{"read", "dl://" + rest}}, nil
}

// parseLastPass: lastpass://ID/field, the ID being the number that
// lpass show --id prints. A name may match several entries.
func parseLastPass(rest string) (*call, error) {
	ps := strings.Split(rest, "/")
	if len(ps) != 2 || !lastPassIDRe.MatchString(ps[0]) || !spacedRe.MatchString(ps[1]) {
		return nil, errors.New("it needs the entry's ID (a number; see: lpass ls --long) and the field: password, username, url, notes or the name of a custom field")
	}
	flag := "--field=" + ps[1]
	switch ps[1] {
	case "password", "username", "url", "notes":
		flag = "--" + ps[1]
	}
	return &call{args: []string{"show", "--color=never", flag, ps[0]}, value: func(out []byte) (string, error) {
		// With several matches, lpass lists them and still succeeds.
		if strings.HasPrefix(strings.TrimSpace(string(out)), "Multiple matches found") {
			return "", &Error{NotFound, "several entries match; use the entry's ID"}
		}
		return string(out), nil
	}}, nil
}

var errUnexpected = &Error{Failed, "its answer was not in the expected form; is the tool up to date?"}

// jsonField picks one field when a secret holds a JSON object. Without a
// field an object is refused: masking could only hide it as a whole, while a
// command prints its parts.
func jsonField(s, field string) (string, error) {
	var m map[string]json.RawMessage
	isObject := json.Unmarshal([]byte(s), &m) == nil && m != nil
	if field == "" {
		if isObject {
			return "", &Error{NoField, "the secret holds several fields; add the one you need to the reference, like #token"}
		}
		return s, nil
	}
	if !isObject {
		return "", &Error{NoField, "the secret is not a JSON object, so it has no fields; leave out #" + field}
	}
	v, ok := m[field]
	if !ok {
		return "", &Error{NoField, "the secret has no field " + field}
	}
	if v[0] == '"' {
		var str string
		if json.Unmarshal(v, &str) == nil {
			return str, nil
		}
	}
	if c := v[0]; c == '-' || c >= '0' && c <= '9' { // a number, as written
		return string(v), nil
	}
	return "", &Error{NoField, "the field " + field + " is not text"}
}
