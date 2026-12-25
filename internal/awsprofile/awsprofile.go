// Package awsprofile gets short-lived credentials for a profile in
// ~/.aws/config through the AWS CLI. It works for IAM Identity Center (SSO),
// assumed roles and credential_process alike. Nothing is stored.
package awsprofile

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ocluso/ocluso/internal/runner"
)

// Creds are temporary credentials.
type Creds struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string
	SessionToken    string
	Expiration      *time.Time
	Region          string `json:"-"`
}

// Env returns the variables AWS tools read. Variables that would point a tool
// at another profile are removed, and a region the user chose is kept.
func (c *Creds) Env() map[string]string {
	env := map[string]string{"AWS_ACCESS_KEY_ID": c.AccessKeyID, "AWS_SECRET_ACCESS_KEY": c.SecretAccessKey, "AWS_SESSION_TOKEN": c.SessionToken,
		"AWS_PROFILE": runner.Unset, "AWS_DEFAULT_PROFILE": runner.Unset, "AWS_SECURITY_TOKEN": runner.Unset}
	if c.SessionToken == "" {
		env["AWS_SESSION_TOKEN"] = runner.Unset
	}
	if c.Region != "" && os.Getenv("AWS_REGION") == "" && os.Getenv("AWS_DEFAULT_REGION") == "" {
		env["AWS_REGION"], env["AWS_DEFAULT_REGION"] = c.Region, c.Region
	}
	return env
}

// EnvNames are the variables that carry the credentials.
var EnvNames = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}

// Profile is one entry of ~/.aws/config.
type Profile struct {
	Name   string `json:"name"`
	SSO    bool   `json:"sso"`
	Region string `json:"region,omitempty"`
	// Login is the SSO profile to sign in to: this one, or the one it assumes
	// its role from. Empty if there is none.
	Login  string `json:"login,omitempty"`
	source string
}

// Chosen reports whether the environment already says which AWS credentials to use.
func Chosen() bool {
	return os.Getenv("AWS_ACCESS_KEY_ID") != "" || os.Getenv("AWS_PROFILE") != "" || os.Getenv("AWS_DEFAULT_PROFILE") != ""
}

// NoInjectEnv tells ocluso's shims to add nothing. Set while the AWS CLI
// fetches credentials, because a profile may run commands that are shimmed.
const NoInjectEnv = "OCLUSO_NO_INJECT"

var sectionRe = regexp.MustCompile(`^\[\s*(?:profile\s+)?["']?([^\]"']+?)["']?\s*\]`)

// Profiles reads the profiles in the AWS config file. No secrets are read.
func Profiles(home string) ([]Profile, error) {
	path := os.Getenv("AWS_CONFIG_FILE")
	if path == "" {
		path = filepath.Join(home, ".aws", "config")
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Profile
	in := false
	for sc := bufio.NewScanner(f); sc.Scan(); {
		line := strings.TrimSpace(sc.Text())
		if m := sectionRe.FindStringSubmatch(line); m != nil {
			in = strings.HasPrefix(line, "[default") || regexp.MustCompile(`^\[\s*profile\s`).MatchString(line)
			if in {
				out = append(out, Profile{Name: m[1]})
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !in || !ok {
			continue
		}
		p := &out[len(out)-1]
		switch strings.TrimSpace(k) {
		case "sso_session", "sso_start_url":
			p.SSO = true
		case "source_profile":
			p.source = strings.TrimSpace(v)
		case "region":
			p.Region = strings.TrimSpace(v)
		}
	}
	byName := map[string]Profile{}
	for _, p := range out {
		byName[p.Name] = p
	}
	for i := range out {
		for p, hops := out[i], 0; hops < 5; hops++ {
			if p.SSO {
				out[i].Login = p.Name
				break
			}
			if p = byName[p.source]; p.Name == "" {
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ErrSignIn means the profile's session has ended.
type ErrSignIn struct{ Profile string }

func (e ErrSignIn) Error() string {
	return fmt.Sprintf("the AWS session for profile %s has ended", e.Profile)
}

// command runs the real AWS CLI: a shim would inject credentials again, and
// credentials already in the environment would win over the profile.
func command(ctx context.Context, shimDir string, args ...string) (*exec.Cmd, error) {
	bin, err := runner.LookPath("aws", shimDir)
	if err != nil {
		return nil, errors.New("the AWS CLI (aws) is not installed or not on PATH")
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	for _, kv := range os.Environ() {
		switch k, _, _ := strings.Cut(kv, "="); k {
		case "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE":
		default:
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, NoInjectEnv+"=1")
	return cmd, nil
}

// Get returns current credentials for profile.
func Get(ctx context.Context, home, shimDir, profile string) (*Creds, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd, err := command(ctx, shimDir, "configure", "export-credentials", "--profile", profile, "--format", "process")
	if err != nil {
		return nil, err
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // and what it started
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		for _, s := range []string{"Error loading SSO Token", "Error when retrieving token from sso", "Token has expired and refresh failed", "SSO session associated with this profile", "ExpiredToken"} {
			if strings.Contains(msg, s) {
				return nil, ErrSignIn{profile}
			}
		}
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		return nil, fmt.Errorf("aws could not get credentials for profile %s: %s", profile, msg)
	}
	var c Creds
	if json.Unmarshal(out.Bytes(), &c) != nil || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return nil, fmt.Errorf("aws returned no credentials for profile %s", profile)
	}
	ps, _ := Profiles(home)
	for _, p := range ps {
		if p.Name == profile {
			c.Region = p.Region
		}
	}
	return &c, nil
}

// Login starts a browser sign-in for profile.
func Login(ctx context.Context, home, shimDir, profile string, stdin, stdout, stderr *os.File) error {
	ps, err := Profiles(home)
	if err != nil {
		return err
	}
	login := ""
	for _, p := range ps {
		if p.Name == profile {
			login = p.Login
		}
	}
	if login == "" {
		return fmt.Errorf("profile %s does not use SSO; renew its session the way you usually do", profile)
	}
	profile = login
	cmd, err := command(ctx, shimDir, "sso", "login", "--profile", profile)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return cmd.Run()
}
