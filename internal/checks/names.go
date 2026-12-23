package checks

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/dotenv"
)

var (
	// endingRe is what people add to a provider's usual name for a second
	// key: CLOUDFLARE_API_TOKEN_2, NPM_TOKEN_PROD.
	endingRe = regexp.MustCompile(`(?i)_(?:V?[0-9]+|PROD|PRODUCTION|LIVE|DEV|DEVELOPMENT|STAGING|STAGE|TEST|TESTING|QA|SANDBOX|OLD|NEW|BACKUP|BAK|PERSONAL|WORK|LOCAL|CI|MAIN|ALT|TMP|TEMP)$`)
	// otherRe is in names of things that belong to a provider and are not a
	// key its check takes: STRIPE_WEBHOOK_SECRET, GITHUB_CLIENT_SECRET,
	// SLACK_APP_TOKEN.
	otherRe = regexp.MustCompile(`(?i)(?:^|_)(?:WEBHOOK|SIGNING|CLIENT|OAUTH|APP|APPLICATION|PUBLIC|PUBLISHABLE|DSN|PRIVATE|SSH|PASSWORD|USER|USERNAME|EMAIL)(?:_|$)`)
)

// noWord lists providers whose name in a variable says too little: an AWS
// variable can hold a region, a Terraform token belongs to one host, often
// not app.terraform.io, DOCKER_HOST is a setting, and an AZURE_ key can be a
// storage account's or Azure OpenAI's, which the check doesn't take.
var noWord = map[string]bool{"aws": true, "jwt": true, "custom": true, "terraform": true, "docker": true, "azure": true}

// byEnv returns the provider whose usual variable name is name, also with
// endings like _2 or _PROD after it.
func byEnv(name string) string {
	for {
		for _, p := range table {
			for _, e := range p.Envs {
				if e == name {
					return p.Name
				}
			}
		}
		short := endingRe.ReplaceAllString(name, "")
		if short == name || short == "" {
			return ""
		}
		name = short
	}
}

// FromName guesses the provider from a key's names, for a value without a
// known format. A provider's usual name counts, also with more before or
// after it (ACME_NPM_TOKEN), and so does a provider's own name as one part of
// it (BOOZ_ALLEN_CLOUDFLARE_TOKEN, DATADOG_BOOZ_ALLEN). A name with two
// providers in it, such as GITHUB_TOKEN_FOR_GITLAB_MIRROR, gets none: they
// are returned instead, so that the user can choose.
func FromName(names ...string) (provider string, several []string) {
	found := map[string]bool{}
	for _, n := range names {
		if p := byEnv(n); p != "" {
			return p, nil
		}
		if dotenv.SettingName(n) || otherRe.MatchString(n) {
			continue
		}
		for endingRe.MatchString(n) {
			n = endingRe.ReplaceAllString(n, "")
		}
		parts := strings.Split(strings.ToUpper(n), "_")
		for _, p := range table {
			if noWord[p.Name] {
				continue
			}
			if contains(parts, strings.ToUpper(p.Name)) {
				found[p.Name] = true
			}
			for _, e := range p.Envs {
				// DD_API_KEY at the start; CO_API_KEY inside ACME_CO_API_KEY could be anyone's.
				if i := index(parts, strings.Split(e, "_")); i == 0 || i > 0 && len(strings.Split(e, "_")[0]) >= 3 {
					found[p.Name] = true
				}
			}
		}
	}
	for p := range found {
		several = append(several, p)
	}
	sort.Strings(several)
	if len(several) == 1 {
		return several[0], nil
	}
	return "", several
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// index returns where run starts in parts, or -1.
func index(parts, run []string) int {
	for i := 0; i+len(run) <= len(parts); i++ {
		ok := true
		for j := range run {
			ok = ok && parts[i+j] == run[j]
		}
		if ok {
			return i
		}
	}
	return -1
}

// randomPart is the least that follows a provider's prefix. A key needs
// about that much to be safe from guessing, so none is shorter.
const randomPart = 16

// TooShort says why value can't be a whole key of the provider's, or "".
// Only providers whose keys are known to be at least so long are judged.
func TooShort(provider, value string) string {
	p := find(provider)
	if p == nil {
		return ""
	}
	least := p.Shortest
	for _, pre := range p.Prefixes {
		if strings.HasPrefix(value, pre) {
			least = max(least, len(pre)+randomPart)
		}
	}
	if len(value) >= least {
		return ""
	}
	return fmt.Sprintf("it is %d characters, far shorter than %s keys are", len(value), p.Label)
}
