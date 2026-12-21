package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// tryWait is how long a test request may take in all.
const tryWait = 30 * time.Second

// Try sends one GET to rawURL with value, through the same kind of gateway a
// command gets for tp ("http"), and returns the HTTP status the host answered
// with. An error means no answer came: the policy doesn't allow the request,
// or the host was not reached. Redirects are not followed: where they lead is
// not what was asked about. The answer's body is thrown away.
func Try(name string, tp TokenPolicy, value, rawURL string) (int, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" ||
		strings.ContainsFunc(rawURL, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return 0, errors.New("the test address must look like https://api.example.com/v1/me, without a user name or #")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if why := tp.allowRequest(http.MethodGet, path); why != "" {
		return 0, errors.New(why)
	}
	rep, gw, err := Local("http", name, u.Host, tp, value)
	if err != nil {
		return 0, err
	}
	defer gw.Close()
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	ctx, cancel := context.WithTimeout(context.Background(), tryWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rep.BaseURL+path, nil)
	if err != nil {
		return 0, errors.New("the test address can't be used")
	}
	auth := rep.StandIn
	if rep.Scheme == string(Bearer) {
		auth = "Bearer " + auth
	}
	req.Header.Set(rep.Header, auth)
	req.Header.Set("User-Agent", "ocluso")
	if strings.EqualFold(u.Host, "api.anthropic.com") { // it answers 400 without
		req.Header.Set("Anthropic-Version", "2023-06-01")
	}
	// Straight to the gateway on this machine, whatever proxy is set; the
	// gateway uses the proxy.
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, fmt.Errorf("%s did not answer within %d seconds", u.Host, int(tryWait.Seconds()))
		}
		return 0, fmt.Errorf("could not reach %s", u.Host)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusForbidden { // the gateway's own refusal?
		var own struct {
			Error struct{ Type, Message string }
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if json.Unmarshal(b, &own) == nil && own.Error.Type == "ocluso" {
			return 0, errors.New(clip(strings.TrimPrefix(own.Error.Message, "ocluso: "), 300))
		}
	}
	return resp.StatusCode, nil
}
