package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/awsprofile"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/fileview"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
)

// `ocluso logins check aws` asks AWS about each key in ~/.aws/credentials. On
// one Mac `move --dry-run` promised five profiles, and AWS then refused all
// five: they had been deleted at AWS long before. Only when asked, because it
// sends each key to AWS (sts:GetCallerIdentity, which needs no permissions and
// changes nothing). A key AWS refuses can go, profile and all, with a copy of
// the file kept without its keys. A key that couldn't be checked is never
// called dead.

// awsKeyCheck is what AWS said about one profile's key.
type awsKeyCheck struct {
	Profile  string `json:"profile"`
	State    string `json:"state"` // works | dead | refused | unchecked | left
	Why      string `json:"why,omitempty"`
	Identity string `json:"identity,omitempty"` // the ARN AWS gave
	Temp     bool   `json:"temporary,omitempty"`

	id, secret, session string
	noRegion            bool
}

// awsCheckable lists the profiles of a credentials file with one key each.
func awsCheckable(text string) (out []*awsKeyCheck) {
	by := map[string]*awsKeyCheck{}
	heads, ids, secrets := map[string]int{}, map[string]int{}, map[string]int{}
	awsSections(strings.Split(text, "\n"), func(_ int, profile, key, value string) {
		c := by[profile]
		if c == nil {
			c = &awsKeyCheck{Profile: profile}
			by[profile] = c
			out = append(out, c)
		}
		switch key {
		case "":
			heads[profile]++
		case "aws_access_key_id":
			c.id = value
			ids[profile]++
		case "aws_secret_access_key":
			c.secret = value
			secrets[profile]++
		case "aws_session_token", "aws_security_token":
			c.session, c.Temp = value, true
		}
	})
	var keep []*awsKeyCheck
	known := decoy.Known()
	for _, c := range out {
		switch {
		case c.id == "" && c.secret == "":
			continue
		case known.Is(c.id) || known.Is(c.secret):
			continue // ocluso's own decoy: AWS has never heard of it, and it is meant to be there
		case c.id == "" || c.secret == "" || heads[c.Profile] > 1 || ids[c.Profile] > 1 || secrets[c.Profile] > 1:
			c.State, c.Why = "left", "ocluso can't read this profile with certainty"
		case strings.HasPrefix(c.id, "ASIA") && c.session == "":
			c.State, c.Why = "left", "a temporary key without its session token"
		}
		keep = append(keep, c)
	}
	return keep
}

// awsOtherPartition names the AWS partition of a region that the global STS
// endpoint doesn't answer for, such as China or GovCloud.
func awsOtherPartition(region string) string {
	for prefix, name := range map[string]string{"cn-": "China", "us-gov-": "GovCloud", "us-iso": "an isolated partition", "eu-isoe-": "an isolated partition"} {
		if strings.HasPrefix(region, prefix) {
			return name
		}
	}
	return ""
}

// checkAWS asks AWS about each key, all at once.
func (a *App) checkAWS(all []*awsKeyCheck) {
	regions := map[string]string{}
	if ps, err := awsprofile.Profiles(config.Home()); err == nil {
		for _, p := range ps {
			regions[p.Name] = p.Region
		}
	}
	base := firstNonEmpty(awsAPI(), checks.DefaultAPI("aws"))
	var wg sync.WaitGroup
	for _, c := range all {
		if c.State != "" {
			continue
		}
		region := firstNonEmpty(regions[c.Profile], firstNonEmpty(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION")))
		c.noRegion = region == ""
		if p := awsOtherPartition(region); p != "" {
			c.State, c.Why = "unchecked", "its region is in "+p+", and ocluso only asks AWS's global endpoint"
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			r := checks.AWSIdentity(ctx, base, checks.AWSCreds{ID: c.id, Secret: c.secret, Session: c.session}, checks.Env{HTTP: a.HTTP, Now: a.Now})
			code := strings.TrimPrefix(r.Message, "AWS says: ")
			switch {
			case r.Status == "valid":
				c.State, c.Identity = "works", r.Identity
			case r.Status != "invalid":
				c.State, c.Why = "unchecked", r.Message
			case code == "ExpiredToken":
				c.State, c.Why = "dead", "its time is up (ExpiredToken)"
			case code == "InvalidClientTokenId":
				c.State, c.Why = "dead", "AWS has no record of this key ID (InvalidClientTokenId)"
			case code == "SignatureDoesNotMatch":
				c.State, c.Why = "refused", "the secret doesn't belong to this key ID (SignatureDoesNotMatch). The key itself may still work with another secret"
			default:
				c.State, c.Why = "refused", "AWS refused it ("+code+")"
			}
		}()
	}
	wg.Wait()
}

func (a *App) cmdLoginsCheck(tools []string, p *args) error {
	profiles := map[string]bool{}
	for _, t := range tools {
		tool, profile, _ := strings.Cut(t, ":")
		if tool != loginAWS {
			return usagef("ocluso checks AWS keys only: ocluso logins check aws")
		}
		if profile != "" {
			profiles[profile] = true
		}
	}
	file := awsCredentials()
	text := string(readPlain(file, 1<<20))
	var todo []*awsKeyCheck
	for _, c := range awsCheckable(text) {
		if len(profiles) == 0 || profiles[c.Profile] {
			todo = append(todo, c)
			delete(profiles, c.Profile)
		}
	}
	for p := range profiles {
		return fmt.Errorf("there is no key for the profile %s in %s. To see them all: ocluso logins", printable(p), tilde(file))
	}
	if len(todo) == 0 {
		if p.has("json") {
			return json.NewEncoder(a.Stdout).Encode(map[string]any{"checked": []any{}})
		}
		a.printf("No AWS key in %s.\n", tilde(file))
		return nil
	}
	a.checkAWS(todo)
	a.audit(audit.Entry{Event: "check", Via: "cli", Command: "ocluso logins check aws", Result: fmt.Sprintf("asked AWS about %s in %s", plural(len(todo), "profile"), tilde(file))})
	var dead []*awsKeyCheck
	for _, c := range todo {
		if c.State == "dead" || c.State == "refused" {
			dead = append(dead, c)
		}
	}
	if p.has("json") && !p.has("delete") {
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"checked": todo})
	}
	if !p.has("json") {
		for _, c := range todo {
			what := map[string]string{"works": "works", "dead": "dead: ", "refused": "refused: ", "unchecked": "couldn't check: ", "left": "left alone: "}[c.State] + c.Why
			if c.Identity != "" {
				what += " (" + c.Identity + ")"
			}
			if c.Temp && c.State == "works" {
				what += ", a temporary key"
			}
			a.printf("  %-9s %-28s %s\n", loginAWS, "profile "+printable(c.Profile), printable(what))
		}
	}
	if len(dead) == 0 {
		return nil
	}
	for _, c := range dead {
		if c.noRegion && !p.has("json") {
			a.printf("ocluso asks AWS's global endpoint, which doesn't know keys for AWS China or GovCloud. For such a key, put the profile's region in ~/.aws/config first.\n")
			break
		}
	}
	names := make([]string, len(dead))
	for i, c := range dead {
		names[i] = printable(c.Profile)
	}
	list := strings.Join(names, ", ")
	if !p.has("delete") {
		if !a.stdinTTY() {
			a.printf("To delete %s from %s, with a copy kept without its keys: ocluso logins check aws --delete\n", plural(len(dead), "profile")+" ("+list+")", tilde(file))
			return nil
		}
		if !a.confirm(fmt.Sprintf("Delete %s (%s) from %s? A copy without its keys is kept.", plural(len(dead), "profile"), list, tilde(file))) {
			a.printf("Nothing changed.\n")
			return nil
		}
	}
	backup, err := a.dropAWSProfiles(file, text, dead)
	if p.has("json") {
		out := map[string]any{"checked": todo}
		if err == nil {
			out["deleted"], out["backup"] = names, backup
		}
		if e := json.NewEncoder(a.Stdout).Encode(out); e != nil {
			return e
		}
	}
	if err != nil {
		return fmt.Errorf("nothing was deleted: %w", err)
	}
	if !p.has("json") {
		a.printf("Deleted %s from %s. A copy without the keys: %s\n", plural(len(dead), "profile"), tilde(file), printable(tilde(backup)))
		if left := awsConfigLeft(dead); len(left) > 0 {
			a.printf("~/.aws/config still has settings for %s. Take them out there if nothing uses them.\n", strings.Join(left, ", "))
		}
	}
	return nil
}

// awsConfigLeft lists the deleted profiles that ~/.aws/config still has.
func awsConfigLeft(dead []*awsKeyCheck) (out []string) {
	ps, _ := awsprofile.Profiles(config.Home())
	for _, c := range dead {
		for _, p := range ps {
			if p.Name == c.Profile {
				out = append(out, printable(c.Profile))
			}
		}
	}
	return out
}

// dropAWSProfiles takes the sections of dead profiles out of the credentials
// file, if their keys are still the ones AWS refused. First it keeps a copy of
// the file with every key blanked out, as `import --clean` does.
func (a *App) dropAWSProfiles(file, text string, dead []*awsKeyCheck) (string, error) {
	gone := map[string]*awsKeyCheck{}
	for _, c := range dead {
		gone[c.Profile] = c
	}
	backup, err := a.blankedAWSCopy(file, text)
	if err != nil {
		return "", err
	}
	var after string
	err = rewriteLines(file, func(lines []string) ([]string, error) {
		same := map[string]int{}
		awsSections(lines, func(_ int, profile, key, value string) {
			if c := gone[profile]; c != nil && (key == "aws_access_key_id" && value == c.id || key == "aws_secret_access_key" && value == c.secret) {
				same[profile]++
			}
		})
		for _, c := range dead {
			if same[c.Profile] != 2 {
				return nil, fmt.Errorf("profile %s changed since AWS was asked; try again", printable(c.Profile))
			}
		}
		out := withoutSections(lines, func(profile string) bool { return gone[profile] != nil })
		after = strings.Join(out, "\n")
		return out, nil
	})
	if err != nil {
		os.Remove(backup)
		return "", err
	}
	var values []string
	for _, c := range dead {
		values = append(values, c.id, c.secret, c.session)
	}
	a.keepChange(file, "Deleted "+plural(len(dead), "AWS profile")+" whose key AWS refused", text, after, values)
	a.audit(audit.Entry{Event: "edit", Via: "cli", Command: "ocluso logins check aws --delete", Result: fmt.Sprintf("deleted %s that AWS refused from %s", plural(len(dead), "profile"), tilde(file))})
	return backup, nil
}

// withoutSections leaves out the sections that drop names, from their head
// to the next one. Comments right above the next head stay: they are about it.
func withoutSections(lines []string, drop func(profile string) bool) []string {
	comment := func(l string) bool {
		t := strings.TrimSpace(l)
		return strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";")
	}
	var out []string
	for i := 0; i < len(lines); {
		m := iniHead.FindStringSubmatch(lines[i])
		if m == nil || !drop(m[1]) {
			out = append(out, lines[i])
			i++
			continue
		}
		j := i + 1
		for j < len(lines) && !iniHead.MatchString(lines[j]) {
			j++
		}
		k := j
		for k > i+1 && j < len(lines) && comment(lines[k-1]) {
			k--
		}
		out = append(out, lines[k:j]...)
		i = j
	}
	if n := len(lines); n > 0 && lines[n-1] == "" && (len(out) == 0 || out[len(out)-1] != "") {
		out = append(out, "") // the file still ends with a line break
	}
	return out
}

// blankedAWSCopy keeps the file as it was, where ocluso keeps its copies, with
// every value but a few harmless settings blanked out.
func (a *App) blankedAWSCopy(file, src string) (string, error) {
	var known []string
	awsSections(strings.Split(src, "\n"), func(_ int, _, key, value string) {
		if value != "" && !contains([]string{"region", "output", "source_profile", "role_arn"}, key) {
			known = append(known, value)
		}
	})
	text := fileview.Blank(fileview.Config, src, known)
	for _, v := range known {
		if strings.Contains(text, v) && len(v) >= 8 {
			return "", errors.New("no copy could be kept: a key in the file can't be blanked out with certainty")
		}
	}
	if err := rcscan.DropBackups(config.BackupDir(), config.Home(), file); err != nil {
		return "", fmt.Errorf("no copy could be kept: %w", err)
	}
	name := strings.TrimPrefix(strings.ReplaceAll(tilde(file), "/", "__"), "~__")
	p := filepath.Join(config.BackupDir(), a.Now().UTC().Format("20060102T150405Z"), name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(text), 0o600)); err != nil {
		return "", fmt.Errorf("no copy could be kept: %w", err)
	}
	return p, nil
}
