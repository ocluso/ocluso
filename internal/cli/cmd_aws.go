package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/awsprofile"
	"github.com/ocluso/ocluso/internal/checks"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/store"
)

// addAWSProfile adds a token that stands for an AWS profile: every use gets
// fresh temporary credentials, so there is no value to store.
func (a *App) addAWSProfile(p *args, name string) error {
	if err := a.refuseAgent("adding an AWS profile"); err != nil {
		return err
	}
	for _, o := range []string{"from-env", "from-rc", "stdin", "store", "env", "command-env", "provider", "check-cmd", "check-url", "with", "rotate-every", "expires"} {
		if p.has(o) {
			return usagef("--%s does not apply to an AWS profile", o)
		}
	}
	if err := validName(name); err != nil {
		return usagef("%v", err)
	}
	profile := p.str("aws-profile")
	ps, err := awsprofile.Profiles(config.Home())
	if err != nil {
		return err
	}
	known := false
	for _, x := range ps {
		known = known || x.Name == profile
	}
	if !known {
		return fmt.Errorf("no profile %q in your AWS config (see: ocluso aws-profiles)", profile)
	}
	t := &store.Token{Name: name, Env: awsprofile.EnvNames, AWSProfile: profile, Provider: "aws", Store: store.AWSProfileStore, CreatedAt: a.Now().UTC()}
	if err := a.applyMeta(t, p); err != nil {
		return err
	}
	if err := a.update(func(f *store.File) error {
		if f.Get(name) != nil {
			return fmt.Errorf("token %s already exists", name)
		}
		if err := f.Conflict(t); err != nil {
			return err
		}
		f.Put(t)
		a.syncShims(f)
		return nil
	}); err != nil {
		return err
	}
	a.audit(audit.Entry{Event: "add", Via: "cli", Tokens: []string{name}, Result: "AWS profile " + profile})
	a.printf("Added %s for AWS profile %s. Nothing is stored: each use gets temporary credentials.\n", name, profile)
	a.printf("Use it: ocluso run -t %s -- <command>\n", name)
	return nil
}

// awsCreds gets temporary credentials for an AWS profile token.
func (a *App) awsCreds(t *store.Token) (*awsprofile.Creds, error) {
	if err := a.allow(t.Name); err != nil {
		return nil, err
	}
	c, err := awsprofile.Get(context.Background(), config.Home(), config.ShimDir(), t.AWSProfile)
	var signIn awsprofile.ErrSignIn
	if errors.As(err, &signIn) {
		return nil, fmt.Errorf("%w; the user can sign in again with: ocluso login %s", err, t.Name)
	}
	return c, err
}

func (a *App) checkAWSProfile(t *store.Token) checks.Result {
	c, err := a.awsCreds(t)
	var signIn awsprofile.ErrSignIn
	if errors.As(err, &signIn) { // normal after a few hours, so not a failure
		return checks.Result{Status: "skipped", Message: err.Error()}
	}
	if err != nil {
		return checks.Result{Status: "error", Message: err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	base := firstNonEmpty(t.APIURL, checks.DefaultAPI("aws"))
	if t.APIURL == "" && strings.HasPrefix(c.Region, "cn-") {
		base = "https://sts." + c.Region + ".amazonaws.com.cn"
	} else if t.APIURL == "" && c.Region != "" {
		base = "https://sts." + c.Region + ".amazonaws.com"
	}
	r := checks.AWSIdentity(ctx, base, checks.AWSCreds{ID: c.AccessKeyID, Secret: c.SecretAccessKey, Session: c.SessionToken}, checks.Env{HTTP: a.HTTP, Now: a.Now})
	if r.Status == "valid" && c.Expiration != nil {
		r.Message = "signed in; these credentials last until " + c.Expiration.Local().Format("15:04")
	}
	return r
}

// awsNames reports whether any of names carries AWS credentials.
func awsNames(names []string) bool {
	for _, n := range awsprofile.EnvNames {
		if contains(names, n) {
			return true
		}
	}
	return false
}

// cmdLogin signs in to the AWS profile behind a token.
func (a *App) cmdLogin(in []string) error {
	if err := a.refuseAgent("signing in to AWS"); err != nil {
		return err
	}
	if len(in) != 1 {
		return usagef("usage: ocluso login NAME")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(in[0])
	if t == nil {
		return noToken(f, in[0])
	}
	if t.AWSProfile == "" {
		return fmt.Errorf("%s is not an AWS profile token", in[0])
	}
	if err := awsprofile.Login(context.Background(), config.Home(), config.ShimDir(), t.AWSProfile, os.Stdin, os.Stdout, os.Stderr); err != nil {
		return fmt.Errorf("sign-in did not finish: %w", err)
	}
	_, err = a.runChecks([]string{t.Name}, false, false)
	return err
}

func (a *App) cmdAWSProfiles(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	ps, err := awsprofile.Profiles(config.Home())
	if err != nil {
		return err
	}
	if p.has("json") {
		if ps == nil {
			ps = []awsprofile.Profile{}
		}
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"profiles": ps})
	}
	if len(ps) == 0 {
		a.printf("No AWS profiles on this machine. Make one: aws configure sso\n")
	}
	for _, x := range ps {
		kind := ""
		if x.SSO {
			kind = "SSO"
		}
		a.printf("%-40s %-4s %s\n", x.Name, kind, x.Region)
	}
	return nil
}
