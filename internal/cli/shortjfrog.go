package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// JFrog access tokens for the hour. The token in ocluso makes one for its own
// user, with the user's permissions (scope applied-permissions/user, the only
// one a user who isn't an admin may ask for), that ends after an hour. JFrog
// keeps no record of a token that short and can't revoke one: it just ends.
// https://docs.jfrog.com/administration/reference/createToken
// https://docs.jfrog.com/administration/docs/access-tokens
//
// The token goes only to the platform address the key was set up with.

const jfrogLife = time.Hour

func jfrogMint(ctx context.Context, h *http.Client, base, token string, life time.Duration, now time.Time) (shortChild, error) {
	form := url.Values{"scope": {"applied-permissions/user"}, "expires_in": {strconv.Itoa(int(life / time.Second))}, "refreshable": {"false"}, "description": {"ocluso, for one command"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/access/api/v1/tokens", strings.NewReader(form.Encode()))
	if err != nil {
		return shortChild{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	code, raw, err := send(h, req)
	if err != nil {
		return shortChild{}, errors.New("could not reach JFrog at " + hostOf(base))
	}
	var ans struct {
		Access    string `json:"access_token"`
		ExpiresIn int    `json:"expires_in"`
		Errors    []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	_ = json.Unmarshal(raw, &ans)
	says := ""
	if len(ans.Errors) > 0 {
		says = ": " + ans.Errors[0].Message
	}
	switch {
	case code == 401:
		return shortChild{}, errors.New("JFrog does not accept the token (HTTP 401)")
	case code == 403:
		return shortChild{}, fmt.Errorf("JFrog doesn't let it make tokens for an hour (HTTP 403%s): the admin may have set a shorter maximum, or turned off tokens for users", says)
	case code != 200 || ans.Access == "":
		return shortChild{}, fmt.Errorf("JFrog made no token (HTTP %d%s)", code, says)
	}
	ends := time.Duration(ans.ExpiresIn) * time.Second
	if ends <= 0 || ends > life {
		ends = life
	}
	return shortChild{Value: ans.Access, Until: now.Add(ends)}, nil
}

// prepareJFrog checks, before an edit turns on --short-lived for a JFrog
// token, that its platform makes tokens from it, and returns the address the
// token will only ever be sent to.
func (a *App) prepareJFrog(t *store.Token, given string) (string, error) {
	addr := strings.TrimRight(firstNonEmpty(given, t.APIURL), "/")
	if addr == "" {
		return "", fmt.Errorf("nothing was changed: say where your JFrog platform is: ocluso edit %s --short-lived --api-url https://ACME.jfrog.io", t.Name)
	}
	if u, err := url.Parse(addr); err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return "", fmt.Errorf("nothing was changed: %q is not a JFrog platform's https:// address", addr)
	}
	kr, err := a.keyring()
	if err != nil {
		return "", err
	}
	v, err := kr.Fetch(t.Name)
	if err != nil {
		return "", fmt.Errorf("nothing was changed: cannot read %s: %w", t.Name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// A real try: a token for 5 minutes that nobody gets, as JFrog can't revoke it.
	if _, err := jfrogMint(ctx, a.shortHTTP(), addr, v, 5*time.Minute, a.Now()); err != nil {
		return "", fmt.Errorf("nothing was changed: %s at %s: %v", t.Name, addr, err)
	}
	if c, err := checks.ParseJWT(v); err == nil && strings.Contains(c.Scp, "admin") {
		a.printf("  %s is an admin's token; the ones commands get have only the permissions of its user (%s), not admin.\n", t.Name, checks.JFrogUser(c.Sub))
	}
	return addr, nil
}
