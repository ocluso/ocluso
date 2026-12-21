package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/config"
)

// The Azure CLI keeps its logins in ~/.azure ($AZURE_CONFIG_DIR), in plain
// text on a Mac and on Linux. Only Windows encrypts them.
// https://learn.microsoft.com/cli/azure/msal-based-azure-cli
//
//	msal_token_cache.json           people's sign-ins: a refresh token each
//	service_principal_entries.json  service principals, with their secret
//	accessTokens.json               both, from az before 2.30. No az since reads it
//
// az renews the sign-ins and reads the secrets from the file itself. It can't
// ask another program for either, so ocluso only shows them. There is
// core.encrypt_token_cache, but azure-cli-core/azure/cli/core/util.py calls it
// experimental, Microsoft doesn't document it, and on a Mac persistence.py puts
// both files into one keychain item with a fixed name. So it isn't suggested.

const loginAzure = "az"

func azureDir() string {
	return untilde(firstNonEmpty(os.Getenv("AZURE_CONFIG_DIR"), filepath.Join(config.Home(), ".azure")))
}

// azure files, in the order of azureFiles.
const azureCache, azurePrincipals, azureOld = 0, 1, 2

func azureFiles() []string {
	d := azureDir()
	return []string{filepath.Join(d, "msal_token_cache.json"), filepath.Join(d, "service_principal_entries.json"), filepath.Join(d, "accessTokens.json")}
}

// The shape MSAL gives its cache: https://github.com/AzureAD/microsoft-authentication-library-for-python
// (msal/token_cache.py). Access and ID tokens end within the hour and aren't counted.
type azureMSAL struct {
	RefreshToken map[string]struct {
		Secret string `json:"secret"`
	} `json:"RefreshToken"`
}

type azurePrincipal struct {
	ClientID string `json:"client_id"`
	Secret   string `json:"client_secret"`
}

// What ADAL kept, before az 2.30: a person's refresh token, or a service
// principal's secret in accessToken.
type azureADAL struct {
	Refresh  string `json:"refreshToken"`
	Access   string `json:"accessToken"`
	ClientID string `json:"servicePrincipalId"`
}

// azureSignIns returns the refresh tokens of people's sign-ins, for counting only.
func azureSignIns() (out []string) {
	var c azureMSAL
	_ = json.Unmarshal(readPlain(azureFiles()[azureCache], 16<<20), &c)
	for _, e := range c.RefreshToken {
		if e.Secret != "" {
			out = append(out, e.Secret)
		}
	}
	return out
}

// azureSecrets returns the service principals that az keeps a secret of.
// Those with a certificate's path or a federated token keep no secret here.
func azureSecrets() (out []azurePrincipal) {
	var l []azurePrincipal
	_ = json.Unmarshal(readPlain(azureFiles()[azurePrincipals], 4<<20), &l)
	for _, p := range l {
		if p.Secret != "" {
			out = append(out, p)
		}
	}
	return out
}

// azureLeftOver returns what lasts in the old file of az before 2.30.
func azureLeftOver() (out []string) {
	var l []azureADAL
	_ = json.Unmarshal(readPlain(azureFiles()[azureOld], 16<<20), &l)
	for _, e := range l {
		switch {
		case e.Refresh != "":
			out = append(out, e.Refresh)
		case e.ClientID != "" && e.Access != "":
			out = append(out, e.Access)
		}
	}
	return out
}

// A service principal is named by its client ID, which az logout needs.
var azureIDRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.-]{0,63}$`)

const (
	azureSignInWhy = "az renews them and writes them back, so a copy in ocluso would stop working. On a Mac with Company Portal: az config set core.enable_broker_on_mac=true (az 2.91 or later, a preview), az account clear, then az login, and the broker keeps them. Without it: az logout where you don't need it"
	azureOldWhy    = "it is left over from az before 2.30, and no newer az reads it. If az --version says 2.30 or later: rm " // and the file
)

func azureSecretWhy(id string) string {
	return "az reads the secret from this file itself, and can't ask another program for it. Better: az logout --username " + id +
		". Azure's SDKs and terraform can have it from ocluso: ocluso add AZURE_CLIENT_SECRET (terraform: ARM_CLIENT_SECRET), then ocluso run -t NAME -- ..."
}

func azureLogins() (out []*login) {
	add := func(what, why string) {
		out = append(out, &login{Tool: loginAzure, What: what, State: "left", Why: why})
	}
	if len(azureSignIns()) > 0 {
		add("Azure sign-ins", azureSignInWhy)
	}
	seen := map[string]bool{}
	for _, p := range azureSecrets() {
		id := p.ClientID
		if !azureIDRe.MatchString(id) {
			id = "APP_ID"
		}
		if !seen[id] {
			seen[id] = true
			add("service principal "+id, azureSecretWhy(id))
		}
	}
	if len(azureLeftOver()) > 0 {
		file := tilde(azureFiles()[azureOld])
		rm := shellQuoteIf(file)
		if rest, ok := strings.CutPrefix(file, "~/"); ok {
			rm = "~/" + shellQuoteIf(rest)
		}
		add(printable(file), azureOldWhy+printable(rm))
	}
	return out
}

// othersRead reports whether other users of this computer can read the file.
func othersRead(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().Perm()&0o044 != 0
}
