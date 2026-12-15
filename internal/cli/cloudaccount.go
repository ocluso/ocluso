package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/DeeAjayi/ocluso/internal/alerts"
	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/runner"
)

// `ocluso alerts cloud` looks for an alert's cluster in the account the user is
// signed in to, with the cloud's own program and commands that only list.

// cloudCluster is a cluster's address at a cloud that can be asked about it.
type cloudCluster struct {
	cloud, tool, login string // "Azure", "az", "az login"
	host, region       string
}

var eksHost = regexp.MustCompile(`(?i)^[0-9a-f]+\.[a-z0-9]+\.([a-z0-9-]+)\.eks\.amazonaws\.com$`)

// cloudOf says which cloud an alert's cluster is at, going by its address.
func cloudOf(it *alerts.Item) (c cloudCluster, ok bool) {
	if it.Cluster == nil {
		return c, false
	}
	_, host, ok := strings.Cut(strings.ToLower(it.Cluster.Server), "://")
	if !ok {
		return c, false
	}
	host, _, _ = strings.Cut(host, "/")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if strings.HasSuffix(host, ".azmk8s.io") {
		return cloudCluster{"Azure", "az", "az login", host, ""}, true
	}
	if m := eksHost.FindStringSubmatch(host); m != nil {
		return cloudCluster{"AWS", "aws", "aws login, or aws sso login", host, m[1]}, true
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsPrivate() && !ip.IsLoopback() { // Google's clusters have no name
		return cloudCluster{"Google Cloud", "gcloud", "gcloud auth login", host, ""}, true
	}
	return c, false
}

// bin finds the cloud's program, or "".
func (c cloudCluster) bin() string {
	bin, err := runner.LookPath(c.tool, config.ShimDir())
	if err != nil || !filepath.IsAbs(bin) {
		return ""
	}
	return bin
}

// look asks the user's account. An error says why there is no answer.
func (c cloudCluster) look(ctx context.Context) (*checks.Place, error) {
	bin := c.bin()
	if bin == "" {
		return nil, fmt.Errorf("this needs %s, and there is no program with that name on PATH", c.tool)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	list := func(into any, args ...string) error {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.WaitDelay = time.Second
		cmd.Env = append(os.Environ(), "AWS_PAGER=", "CLOUDSDK_CORE_DISABLE_PROMPTS=1", "AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no")
		out, err := cmd.Output()
		if err == nil && json.Unmarshal(out, into) == nil {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%s did not answer in time", c.tool)
		}
		said := ""
		if x := (*exec.ExitError)(nil); errors.As(err, &x) {
			if said = strings.Join(strings.Fields(string(x.Stderr)), " "); said != "" {
				said = ". It said: " + shortenText(printable(said), 200)
			}
		}
		return fmt.Errorf("%s could not list your clusters. If you are not signed in, run: %s%s", c.tool, c.login, said)
	}
	found := func(format string, v ...any) (*checks.Place, error) {
		return &checks.Place{OK: true, Text: fmt.Sprintf(format, v...)}, nil
	}
	switch c.cloud {
	case "Azure":
		var l []struct{ Name, Group, Host, Private string }
		if err := list(&l, "aks", "list", "--only-show-errors", "--output", "json", "--query", "[].{name:name,group:resourceGroup,host:fqdn,private:privateFqdn}"); err != nil {
			return nil, err
		}
		for _, x := range l {
			if strings.EqualFold(x.Host, c.host) || strings.EqualFold(x.Private, c.host) {
				return found("Your Azure account has this cluster: %s, in the resource group %s", printable(x.Name), printable(x.Group))
			}
		}
		return &checks.Place{Text: "Not in the Azure subscription az uses now. It can be in another one"}, nil
	case "AWS":
		var l struct{ Clusters []string }
		if err := list(&l, "eks", "list-clusters", "--region", c.region, "--output", "json"); err != nil {
			return nil, err
		}
		for i, n := range l.Clusters {
			if i == 20 {
				return nil, fmt.Errorf("your AWS account has more than 20 clusters in %s, and it is none of the first 20", c.region)
			}
			var at string
			if err := list(&at, "eks", "describe-cluster", "--name", n, "--region", c.region, "--query", "cluster.endpoint", "--output", "json"); err != nil {
				return nil, err
			}
			if strings.EqualFold(strings.TrimPrefix(at, "https://"), c.host) {
				return found("Your AWS account has this cluster: %s, in %s", printable(n), c.region)
			}
		}
		return &checks.Place{Text: "Not in the AWS account aws uses now. It can be in another one"}, nil
	}
	var l []struct{ Name, Location, Endpoint string }
	if err := list(&l, "container", "clusters", "list", "--format", "json(name,location,endpoint)"); err != nil {
		return nil, err
	}
	for _, x := range l {
		if x.Endpoint == c.host {
			return found("Your Google Cloud project has this cluster: %s, in %s", printable(x.Name), printable(x.Location))
		}
	}
	return &checks.Place{Text: "Not in the Google Cloud project gcloud uses now. It can be in another one, or not at Google at all"}, nil
}

// cloudSays is what the user's account says, for Claude. nil: nothing to say.
func cloudSays(ctx context.Context, it *alerts.Item) *checks.Place {
	c, ok := cloudOf(it)
	if !ok {
		return nil
	}
	p, err := c.look(ctx)
	if err != nil || !p.OK && c.cloud == "Google Cloud" { // an address that is only a number can be anybody's
		return nil
	}
	return p
}

// cmdAlertsCloud answers `alerts cloud [ID]`. Agents were refused before.
func (a *App) cmdAlertsCloud(s *alerts.State, p *args) error {
	if len(p.pos) > 2 {
		return usagef("usage: ocluso alerts cloud [ID] [--json]")
	}
	it, err := pickAlert(s, p.pos[1:], func(x *alerts.Item) bool { _, ok := cloudOf(x); return ok })
	if err != nil {
		return err
	}
	if it == nil {
		return errors.New("there is no alert about a cluster at Azure, AWS or Google Cloud")
	}
	c, ok := cloudOf(it)
	if !ok {
		return errors.New("this alert is not about a cluster at Azure, AWS or Google Cloud, so there is no account to look in")
	}
	if !p.has("json") {
		a.printf("About: %s\n       %s\n", alertLine(*it), shortenText(printable(it.Cluster.Server), 100))
	}
	says, err := c.look(context.Background())
	if err != nil {
		return err
	}
	if p.has("json") {
		return json.NewEncoder(a.Stdout).Encode(says)
	}
	a.printf("\n%s\n", says.Text)
	return nil
}

// pickAlert returns the alert with the given id, or the newest open one that fits.
func pickAlert(s *alerts.State, id []string, fits func(*alerts.Item) bool) (it *alerts.Item, err error) {
	for i := range s.Items {
		if x := &s.Items[i]; len(id) > 0 && x.ID == id[0] || len(id) == 0 && x.Open && fits(x) {
			it = x // the newest
		}
	}
	if it == nil && len(id) > 0 {
		return nil, fmt.Errorf("there is no alert %s; see: ocluso alerts --json", printable(id[0]))
	}
	return it, nil
}
