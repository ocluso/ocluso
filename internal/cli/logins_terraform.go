package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// `terraform login` and `tofu login` write ~/.terraform.d/credentials.tfrc.json.
// For a host that isn't in there they ask a credentials helper. Both read every
// *.tfrc file in ~/.terraform.d, so the helper is set in a file of ocluso's own
// and the user's .terraformrc stays as it is. Two helpers are an error to them,
// so with another one nothing is moved.
// https://developer.hashicorp.com/terraform/internals/credentials-helpers
// https://opentofu.org/docs/internals/credentials-helpers/
// https://github.com/hashicorp/terraform/blob/main/internal/command/cliconfig/cliconfig.go

func terraformDir() string  { return filepath.Join(config.Home(), ".terraform.d") }
func terraformFile() string { return filepath.Join(terraformDir(), "credentials.tfrc.json") }
func terraformRC() string   { return filepath.Join(terraformDir(), "ocluso.tfrc") }
func terraformHelper() string {
	return filepath.Join(terraformDir(), "plugins", "terraform-credentials-ocluso")
}

var (
	tfHelperRe = regexp.MustCompile(`(?m)^[^#\n]*\bcredentials_helper\b`)
	tfCredsRe  = regexp.MustCompile(`(?m)^\s*"?credentials"?\s+"([^"\n]+)"`)
)

// terraformSettings are the files that terraform and tofu read besides
// credentials.tfrc.json and ocluso's own.
func terraformSettings() (out []string) {
	home := config.Home()
	xdg := firstNonEmpty(os.Getenv("XDG_CONFIG_HOME"), filepath.Join(home, ".config"))
	out = []string{filepath.Join(home, ".terraformrc"), filepath.Join(home, ".tofurc"), filepath.Join(xdg, "opentofu", "tofurc")}
	for _, v := range []string{"TF_CLI_CONFIG_FILE", "TERRAFORM_CONFIG"} {
		if p := os.Getenv(v); p != "" {
			out = append(out, p)
		}
	}
	for _, d := range []string{terraformDir(), filepath.Join(xdg, "opentofu"), "/etc/xdg/opentofu", filepath.Join(home, "Library", "Application Support", "org.opentofu")} {
		for _, g := range []string{"*.tfrc", "*.tfrc.json"} {
			m, _ := filepath.Glob(filepath.Join(d, g))
			for _, p := range m {
				if p != terraformFile() && p != terraformRC() {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func terraformCut(text, host, token string) (string, *store.LoginUndo, error) {
	return cutLogin(terraformFile(), text, token, cutMember(host, "credentials"))
}

type terraformConfig struct {
	Credentials map[string]map[string]any `json:"credentials"`
}

func (a *App) terraformLogins(f *store.File) (out []*login) {
	text := string(readPlain(terraformFile(), 1<<20))
	var c terraformConfig
	if text != "" && json.Unmarshal([]byte(text), &c) != nil {
		return []*login{{Tool: loginTerraform, What: tilde(terraformFile()), State: "left", Why: errOdd.Error(), safe: true}}
	}
	other, byHand := "", map[string]string{}
	if tfHelperRe.MatchString(text) {
		other = terraformFile()
	}
	for _, p := range terraformSettings() {
		b := string(readPlain(p, 1<<20))
		if tfHelperRe.MatchString(b) {
			other = p
		}
		for _, m := range tfCredsRe.FindAllStringSubmatch(b, -1) {
			byHand[m[1]] = p
		}
		var j terraformConfig
		_ = json.Unmarshal([]byte(b), &j)
		for h := range j.Credentials {
			byHand[h] = p
		}
	}
	names := map[string]bool{}
	for _, host := range slices.Sorted(maps.Keys(c.Credentials)) {
		e := c.Credentials[host]
		token, _ := e["token"].(string)
		if len(e) == 0 {
			continue
		}
		l := &login{Tool: loginTerraform, What: host, State: "left", profile: host}
		out = append(out, l)
		name, ours := hostKey(loginTerraform, host), loginOf(f, loginTerraform+":"+host)
		switch {
		case !loginHostRe.MatchString(host):
			l.Why = "its name has characters ocluso can't use"
		case ours != nil:
			l.Why = "ocluso already has " + ours.Name + ". To keep this one instead: ocluso logins drop " + l.one() + ", then ocluso logins move terraform"
		case other != "":
			l.Why = "terraform already has a credentials helper (" + printable(tilde(other)) + "), and can't have two. To let that one keep it: terraform logout " + host + ", then terraform login " + host
		case byHand[host] != "":
			l.Why = printable(tilde(byHand[host])) + " has a login for it too. Take that out first"
		case len(e) != 1 || validateValue(token) != nil:
			l.Why = errOdd.Error()
		case f.Get(name) != nil || names[name]:
			l.Why = "ocluso already has a key called " + name
		default:
			if _, _, err := terraformCut(text, host, token); err != nil {
				l.Why = err.Error()
				break
			}
			l.State, l.value = "open", token
		}
		names[name] = true
	}
	for _, host := range slices.Sorted(maps.Keys(byHand)) {
		if c.Credentials[host] == nil {
			out = append(out, &login{Tool: loginTerraform, What: host, State: "left", profile: host,
				Why: "it was written into " + printable(tilde(byHand[host])) + " by hand. Take it out there, then: terraform login " + printable(host) + ", and move"})
		}
	}
	return out
}

func (a *App) moveTerraform(l *login) error {
	l.Token = hostKey(loginTerraform, l.profile)
	before := string(readPlain(terraformFile(), 1<<20))
	after, undo, err := terraformCut(before, l.profile, l.value)
	if err != nil {
		return err
	}
	err = a.moveFileLogin(terraformToken(l.profile, l.value, undo), l.value, before, after, setTerraformHelper)
	if err != nil {
		a.tidyHelpers()
	}
	return err
}

func terraformToken(host, value string, undo *store.LoginUndo) *store.Token {
	n := hostKey(loginTerraform, host)
	return &store.Token{Name: n, Env: []string{n}, Provider: loginProvider(host, value), Login: loginTerraform + ":" + host, LoginUndo: undo}
}

// setTerraformHelper: without ocluso the helper says that it has no login, or
// nothing would work any more, not even for hosts that need none.
func setTerraformHelper() error {
	self, err := selfPath()
	if err != nil {
		return err
	}
	err = ownHelper(terraformHelper(), "#!/bin/sh\n"+helperMark+" for terraform and tofu. To undo: ocluso logins restore terraform\n"+
		"if [ -x "+shellQuote(self)+" ]; then exec "+shellQuote(self)+" terraform-login \"$@\"; fi\n"+
		"if [ \"$1\" = get ]; then echo '{}'; exit 0; fi\necho 'ocluso is gone, and it kept this login' >&2\nexit 1\n", 0o755)
	if err != nil {
		return err
	}
	return ownHelper(terraformRC(), helperMark+". To undo: ocluso logins restore terraform\ncredentials_helper \"ocluso\" {\n  args = []\n}\n", 0o644)
}

// tidyHelpers takes helpers away that keep no login any more.
func (a *App) tidyHelpers() {
	f, err := a.load()
	if err != nil {
		return
	}
	left := map[string]bool{}
	for _, t := range f.Tokens {
		tool, _, _ := strings.Cut(t.Login, ":")
		left[tool] = true
	}
	if !left[loginTerraform] {
		dropHelper(terraformRC(), terraformHelper())
	}
	if !left[loginDocker] {
		dropHelper(filepath.Join(config.ShimDir(), dockerHelper))
	}
}

func (a *App) returnTerraform(l *login, drop bool) error {
	defer a.tidyHelpers()
	return a.returnFileLogin(l, drop, terraformFile(), "{}\n", func(_ *store.Token, v string) string { return strings.Trim(jsonText(v), `"`) },
		func(text string, _ *store.Token, token string) (string, error) {
			if drop {
				return text, nil
			}
			var c terraformConfig
			if err := json.Unmarshal([]byte(text), &c); err != nil {
				return "", errors.New(tilde(terraformFile()) + " is not valid JSON")
			}
			if c.Credentials[l.profile] != nil {
				return "", fmt.Errorf("%s has another login for %s now. Take that out first, or give up the old one: ocluso logins drop %s", tilde(terraformFile()), l.profile, l.one())
			}
			return makeChanges(text, addMember(l.profile, `{"token": "`+token+`"}`, "credentials"))
		})
}

// cmdTerraformLogin answers terraform and tofu as their credentials helper.
func (a *App) cmdTerraformLogin(in []string) error {
	if len(in) != 2 {
		return usagef("ocluso terraform-login is for terraform; see: ocluso logins")
	}
	verb, host := in[0], in[1]
	ask := ""
	if verb == "store" { // must be read in any case
		ask = a.readAsk()
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := loginOf(f, loginTerraform+":"+host)
	to := "terraform -> " + printable(host)
	client, _, asks := askingClient(" terraform tofu ")
	if client != "" {
		to = client + " -> " + printable(host)
	}
	if asks == nil && a.Agent { // other settings can say that the host is somewhere else
		asks = a.sameEnv("TF_CLI_CONFIG_FILE", "TERRAFORM_CONFIG")
	}
	switch {
	case verb == "get" && t == nil: // it asks about every host
		a.printf("{}\n")
		return nil
	case verb == "get":
		v, err := a.handLogin(t, "terraform", to, asks)
		if err != nil {
			return err
		}
		return json.NewEncoder(a.Stdout).Encode(map[string]string{"token": v})
	case verb == "forget" && t == nil:
		return nil
	case verb == "forget":
		if err := a.mayChange(t, "terraform", to, asks); err != nil {
			return err
		}
		return fmt.Errorf("%s was not deleted: ocluso keeps it. To delete it: ocluso logins drop %s", t.Name, t.Login)
	case verb == "store":
		if err := a.mayChange(t, "terraform", to, asks); err != nil {
			return err
		}
		var c map[string]any
		_ = json.Unmarshal([]byte(ask), &c)
		token, _ := c["token"].(string)
		if len(c) != 1 || validateValue(token) != nil || !loginHostRe.MatchString(host) {
			return errors.New("ocluso can't keep this login")
		}
		if t != nil {
			return a.againFileLogin(t, "", token, "terraform")
		}
		return a.keepLogin(terraformToken(host, token, nil), token)
	}
	return usagef("ocluso terraform-login is for terraform; see: ocluso logins")
}
