package cli

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// docker keeps logins as base64 under "auths" in ~/.docker/config.json, unless
// "credsStore" or "credHelpers" names a program to ask. `logins move` takes one
// out and sets credHelpers for that registry only, so a credsStore or another
// helper goes on as before.
// https://docs.docker.com/reference/cli/docker/login/#credential-helpers
// https://github.com/docker/cli/blob/master/cli/config/configfile/file.go
// https://github.com/docker/docker-credential-helpers

// dockerHub is what docker calls Docker Hub in that file.
const dockerHub = "https://index.docker.io/v1/"

const dockerHelper = "docker-credential-ocluso"

// dockerNone is the answer that makes docker go on without a login.
const dockerNone = "credentials not found in native keychain"

// dockerClients sign in to registries themselves and read docker's file. None
// prints a login, but for `crane auth`.
const dockerClients = " docker docker-compose docker-buildx buildctl podman buildah skopeo nerdctl crane ko cosign trivy syft grype oras pack helm tofu "

// loginHostRe: names that mean the same to every program.
var loginHostRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$`)

func dockerFile() string {
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		dir = filepath.Join(config.Home(), ".docker")
	}
	return filepath.Join(dir, "config.json")
}

// hostKey names the key for the login of tool at host.
func hostKey(tool, host string) string {
	if host == "docker.io" {
		return "DOCKER_LOGIN"
	}
	return strings.ToUpper(tool) + "_LOGIN_" + suffix(host)
}

func loginOf(f *store.File, mark string) *store.Token {
	for _, t := range f.Tokens {
		if t.Login == mark {
			return t
		}
	}
	return nil
}

// dockerKey and dockerHost turn a registry's name into docker's, and back. ""
// is one that docker itself would not look up like that.
func dockerKey(host string) string {
	if host == "docker.io" {
		return dockerHub
	}
	return host
}

func dockerHost(key string) string {
	switch {
	case key == dockerHub:
		return "docker.io"
	case key == "docker.io", key == "index.docker.io", !loginHostRe.MatchString(key):
		return ""
	}
	return key
}

func dockerAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// dockerCut takes the login for key out of the text of config.json.
func dockerCut(file, text, key, auth string) (string, *store.LoginUndo, error) {
	return cutLogin(file, text, auth, cutMember(key, "auths"), addMember(key, `"ocluso"`, "credHelpers"))
}

type dockerConfig struct {
	Auths   map[string]map[string]any `json:"auths"`
	Store   string                    `json:"credsStore"`
	Helpers map[string]string         `json:"credHelpers"`
}

func (a *App) dockerLogins(f *store.File) (out []*login) {
	file := dockerFile()
	text := string(readPlain(file, 1<<20))
	var c dockerConfig
	if json.Unmarshal([]byte(text), &c) != nil {
		return nil // docker can't read it either
	}
	names := map[string]bool{}
	for _, key := range slices.Sorted(maps.Keys(c.Auths)) {
		e := c.Auths[key]
		secret := false
		for k, v := range e {
			secret = secret || k != "email" && k != "serveraddress" && v != nil && v != ""
		}
		if !secret || strings.HasPrefix(key, dockerHub) && key != dockerHub { // the browser's tokens, see below
			continue
		}
		host := dockerHost(key)
		l := &login{Tool: loginDocker, What: firstNonEmpty(host, key), State: "left", profile: host}
		out = append(out, l)
		auth, _ := e["auth"].(string)
		b, err := base64.StdEncoding.DecodeString(auth)
		user, pass, ok := strings.Cut(string(b), ":")
		plain := err == nil && ok && user != "" && dockerAuth(user, pass) == auth && validateValue(pass) == nil
		for k := range e {
			plain = plain && (k == "auth" || k == "email")
		}
		_, browser := c.Auths[dockerHub+"refresh-token"]
		helper, ours := firstNonEmpty(c.Helpers[key], c.Store), loginOf(f, loginDocker+":"+host)
		name := hostKey(loginDocker, host)
		switch {
		case host == "":
			l.Why = "it is stored under an old or unusual address. Sign in again: docker login REGISTRY"
		case ours != nil:
			l.Why = "ocluso already has " + ours.Name + ". To keep this one instead: ocluso logins drop " + l.one() + ", then ocluso logins move docker"
		case helper != "":
			l.Why = "docker asks its credential helper (" + printable(helper) + ") for this registry, so this is an old copy. To clear it: docker login " + host
		case host == "docker.io" && browser:
			l.Why = "docker got it through the browser, with two more tokens that go with it. Better: an access token from hub.docker.com. docker logout, docker login -u NAME, then move"
		case user == "AWS" || user == "oauth2accesstoken" || user == "00000000-0000-0000-0000-000000000000":
			// https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html
			// https://docs.cloud.google.com/artifact-registry/docs/docker/authentication
			// https://learn.microsoft.com/azure/container-registry/container-registry-authentication
			l.safe = true
			l.Why = "a password from " + map[string]string{"AWS": "AWS", "oauth2accesstoken": "Google Cloud"}[user] + ", which ends by itself within hours"
			if user[0] == '0' {
				l.Why = "a password from Azure, which ends by itself within hours"
			}
		case !plain:
			l.Why = "it is not a plain user name and password. Better: docker login with an access token, then move"
		case f.Get(name) != nil || names[name]:
			l.Why = "ocluso already has a key called " + name
		case !a.shimsWork(dockerHelper):
			l.Why = noShims
		default:
			if _, _, err := dockerCut(file, text, key, auth); err != nil {
				l.Why = err.Error()
				break
			}
			l.State, l.value, l.id = "open", pass, user
		}
		names[name] = true
	}
	for _, key := range slices.Sorted(maps.Keys(c.Helpers)) { // ocluso's folder was deleted, or the file came from another computer
		if host := dockerHost(key); c.Helpers[key] == "ocluso" && loginOf(f, loginDocker+":"+host) == nil {
			out = append(out, &login{Tool: loginDocker, What: firstNonEmpty(host, key), State: "left", profile: host, safe: true,
				Why: "docker asks ocluso for it, but ocluso doesn't have it. Take its line out of credHelpers in " + tilde(file) + ", then sign in again"})
		}
	}
	return out
}

func (a *App) moveDocker(l *login) error {
	self, err := selfPath()
	if err != nil {
		return err
	}
	l.Token = hostKey(loginDocker, l.profile)
	file, key := dockerFile(), dockerKey(l.profile)
	before := string(readPlain(file, 1<<20))
	after, undo, err := dockerCut(file, before, key, dockerAuth(l.id, l.value))
	if err != nil {
		return err
	}
	t := &store.Token{Name: l.Token, Env: []string{l.Token}, Provider: loginProvider(l.profile, l.value), Login: loginDocker + ":" + l.profile, LoginUser: l.id, LoginUndo: undo}
	err = a.moveFileLogin(t, l.value, before, after, func() error {
		return ownHelper(filepath.Join(config.ShimDir(), dockerHelper), "#!/bin/sh\n"+helperMark+" for docker. To undo: ocluso logins restore docker\n"+
			"if [ -x "+shellQuote(self)+" ]; then exec "+shellQuote(self)+" docker-login \"$@\"; fi\necho '"+dockerNone+"'\necho 'ocluso is gone, and it kept this login' >&2\nexit 1\n", 0o755)
	})
	if err != nil {
		a.tidyHelpers()
	}
	return err
}

// loginProvider says who can check a login. Never by its format alone: a key
// of the company's own GitLab must not be sent to gitlab.com.
func loginProvider(host, value string) string {
	p := map[string]string{"ghcr.io": "github", "registry.gitlab.com": "gitlab", "app.terraform.io": "terraform"}[host]
	if p != "terraform" && checks.Detect(value) != p {
		return ""
	}
	return p
}

func (a *App) returnDocker(l *login, drop bool) error {
	key := dockerKey(l.profile)
	defer a.tidyHelpers()
	return a.returnFileLogin(l, drop, dockerFile(), "{}\n", func(t *store.Token, v string) string { return dockerAuth(t.LoginUser, v) },
		func(text string, t *store.Token, auth string) (string, error) {
			var c dockerConfig
			if err := json.Unmarshal([]byte(text), &c); err != nil {
				return "", errors.New(tilde(dockerFile()) + " is not valid JSON")
			}
			var todo []change
			if c.Helpers[key] == "ocluso" {
				todo = append(todo, cutMember(key, "credHelpers"))
			}
			if !drop {
				old, there := c.Auths[key]
				if old["auth"] != nil || old["identitytoken"] != nil {
					return "", fmt.Errorf("%s has another login for %s now. Take that out first, or give up the old one: ocluso logins drop %s", tilde(dockerFile()), printable(l.profile), l.one())
				}
				if there { // docker leaves an empty one
					todo = append(todo, cutMember(key, "auths"))
				}
				todo = append(todo, addMember(key, `{"auth": "`+auth+`"}`, "auths"))
			}
			return makeChanges(text, todo...)
		})
}

// dockerAsks refuses a program that would print the login, and an agent that
// has docker hand it to another computer: docker sends it to the one that
// does the work.
func (a *App) dockerAsks() error {
	client, argv, err := askingClient(dockerClients)
	if err != nil {
		return err
	}
	if client == "crane" && contains(argv, "auth") {
		return errors.New("crane auth prints it")
	}
	if !a.Agent {
		return nil
	}
	if err := dockerElsewhere(argv); err != nil {
		return err
	}
	if h, ok := strings.CutPrefix(os.Getenv("DOCKER_HOST"), "unix://"); !ok || badPlace(physical(h)) != "" {
		if err := a.sameEnv("DOCKER_HOST"); err != nil {
			return err
		}
	}
	return a.sameEnv("DOCKER_CONTEXT", "DOCKER_CONFIG")
}

// dockerElsewhere looks at the options before docker's command.
func dockerElsewhere(argv []string) error {
	for i := 1; i < len(argv) && strings.HasPrefix(argv[i], "-"); i++ {
		w, _, has := strings.Cut(argv[i], "=")
		switch {
		case contains([]string{"--host", "--context", "--config", "--authfile"}, w), strings.HasPrefix(w, "-H"), strings.HasPrefix(w, "-c"):
			return errors.New("this command sends docker elsewhere or gives it other settings. Ask the user to run it")
		case !has && contains([]string{"-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"}, w):
			i++
		}
	}
	return nil
}

// cmdDockerLogin answers docker and others as a credential helper.
func (a *App) cmdDockerLogin(in []string) error {
	if len(in) != 1 {
		return usagef("ocluso docker-login is for docker; see: ocluso logins")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	ask := strings.TrimSpace(a.readAsk())
	switch in[0] {
	case "get", "erase":
		host := dockerHost(ask)
		t := loginOf(f, loginDocker+":"+host)
		if host == "" || t == nil {
			a.printf("%s\n", dockerNone)
			return exitError{exitErr, ""}
		}
		to := "docker -> " + host
		if in[0] == "erase" {
			if err := a.mayChange(t, "docker", to, nil); err != nil {
				return err
			}
			return fmt.Errorf("%s was not deleted: ocluso keeps it. To delete it: ocluso logins drop %s", t.Name, t.Login)
		}
		v, err := a.handLogin(t, "docker", to, a.dockerAsks())
		if err != nil { // a public image needs none
			a.printf("%s\n", dockerNone)
			return err
		}
		return json.NewEncoder(a.Stdout).Encode(map[string]string{"ServerURL": ask, "Username": t.LoginUser, "Secret": v})
	case "store":
		var c struct{ ServerURL, Username, Secret string }
		if json.Unmarshal([]byte(ask), &c) != nil {
			return errors.New("docker sent something else than a login")
		}
		host := dockerHost(c.ServerURL)
		t := loginOf(f, loginDocker+":"+host)
		switch {
		case strings.HasPrefix(c.ServerURL, dockerHub) && host == "":
			return errors.New("ocluso can't keep a login from the browser. Use an access token from hub.docker.com: docker login -u NAME")
		case host == "" || t == nil:
			return fmt.Errorf("ocluso doesn't keep a login for %s; see: ocluso logins", printable(c.ServerURL))
		}
		_, _, asks := askingClient(dockerClients)
		if err := a.mayChange(t, "docker", "docker -> "+host, asks); err != nil {
			return err
		}
		if c.Username == "<token>" || c.Username == "" { // an identity token
			return fmt.Errorf("ocluso can't keep the kind of login this registry gave. Have docker keep it itself: ocluso logins drop %s, then sign in again", t.Login)
		}
		return a.againFileLogin(t, c.Username, c.Secret, "docker")
	case "list":
		all := map[string]string{}
		for _, t := range f.Tokens {
			if host, ok := strings.CutPrefix(t.Login, loginDocker+":"); ok {
				all[dockerKey(host)] = t.LoginUser
			}
		}
		return json.NewEncoder(a.Stdout).Encode(all)
	}
	return usagef("ocluso docker-login is for docker; see: ocluso logins")
}
