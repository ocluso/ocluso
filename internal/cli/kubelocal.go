package cli

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/kubeconf"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
)

// Test clusters on this computer (kind, k3d, Docker Desktop and the like)
// each add a context, a cluster and a login, which often stay in kubeconfig
// after the cluster is deleted. `kube move` shows them on one line, and offers to take
// out those that are gone.

// testCluster: the context is one that a tool for test clusters on this
// computer writes. The name alone decides: a cluster at 127.0.0.1 may as
// well be a real one through a tunnel.
func testCluster(context string) bool {
	switch context {
	case "docker-desktop", "minikube", "rancher-desktop", "orbstack":
		return true
	}
	return strings.HasPrefix(context, "kind-") || strings.HasPrefix(context, "k3d-")
}

// localLogin: every context of the login is a test cluster's.
func localLogin(u *kubeUser) bool {
	for _, c := range u.clusters {
		if !testCluster(c.Context) {
			return false
		}
	}
	return len(u.clusters) > 0
}

// localAddr is the address to dial for a server on this computer, known by
// its address alone, or "". No name but localhost is ever looked up.
func localAddr(server string) string {
	u, err := url.Parse(server)
	if err != nil {
		return ""
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	if h != "localhost" && (ip == nil || !ip.IsLoopback() && !ip.IsUnspecified()) {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	if port == "" {
		return ""
	}
	return net.JoinHostPort(h, port)
}

// refused reports whether nothing listens at addr right now: the computer
// said no at once. No answer in time is not counted, it may be busy.
func refused(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err == nil {
		c.Close()
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

// goneContext is a context whose cluster on this computer is not running.
type goneContext struct {
	f                      *kubeFile
	context, cluster, user string
}

// goneLocal finds test clusters' contexts whose server, at an address on
// this computer, refuses a connection now. Only those whose context, cluster
// and login are all in one file, whose login ocluso does not keep, and that
// are not the current one. Nothing is sent anywhere else.
func goneLocal(files []*kubeFile, users []*kubeUser) []goneContext {
	current := ""
	for _, k := range files {
		if k.view != nil {
			current = firstNonEmpty(current, k.view.Current)
		}
	}
	kept := map[*kubeFile]map[string]bool{}
	for _, u := range users {
		if kept[u.f] == nil {
			kept[u.f] = map[string]bool{}
		}
		kept[u.f][u.User] = u.Status == "protected" || u.ours
	}
	var maybe []goneContext
	var addrs []string
	seen := map[string]bool{}
	for _, k := range files {
		if k.view == nil {
			continue
		}
		for _, c := range k.view.Contexts {
			if seen[c.Name] {
				continue
			}
			seen[c.Name] = true
			mine, ok := kept[k][c.Context.User]
			if c.Name == current || !ok || mine || !testCluster(c.Name) {
				continue
			}
			for _, x := range k.view.Clusters {
				if x.Name == c.Context.Cluster {
					if addr := localAddr(x.Cluster.Server); addr != "" {
						maybe, addrs = append(maybe, goneContext{k, c.Name, c.Context.Cluster, c.Context.User}), append(addrs, addr)
					}
					break
				}
			}
		}
	}
	no := make([]bool, len(maybe))
	var wg sync.WaitGroup
	for i := range maybe {
		wg.Add(1)
		go func() { defer wg.Done(); no[i] = refused(addrs[i]) }()
	}
	wg.Wait()
	var out []goneContext
	for i, g := range maybe {
		if no[i] {
			out = append(out, g)
		}
	}
	return out
}

// forgetKube takes the contexts out of their files, with the clusters and
// logins no other context uses. A copy of each file is kept first.
func forgetKube(files []*kubeFile, gone []goneContext, now time.Time) (copies []string, err error) {
	dropped := map[string]bool{}
	for _, g := range gone {
		dropped[g.context] = true
	}
	// What the contexts that stay still use, in any file.
	inUse := map[string]bool{}
	for _, k := range files {
		if k.view == nil {
			continue
		}
		for _, c := range k.view.Contexts {
			if !dropped[c.Name] {
				inUse["c\x00"+c.Context.Cluster], inUse["u\x00"+c.Context.User] = true, true
			}
		}
	}
	by := map[*kubeFile]map[string][]string{}
	var order []*kubeFile
	for _, g := range gone {
		if by[g.f] == nil {
			by[g.f] = map[string][]string{}
			order = append(order, g.f)
		}
		m := by[g.f]
		m["contexts"] = appendNew(m["contexts"], g.context)
		if !inUse["c\x00"+g.cluster] {
			m["clusters"] = appendNew(m["clusters"], g.cluster)
		}
		if !inUse["u\x00"+g.user] {
			m["users"] = appendNew(m["users"], g.user)
		}
	}
	for _, k := range order {
		c, err := forgetIn(k, by[k], now)
		if err != nil {
			return copies, fmt.Errorf("%s was not changed: %w", printable(tilde(k.path)), err)
		}
		copies = append(copies, c)
	}
	return copies, nil
}

func appendNew(l []string, s string) []string {
	if contains(l, s) {
		return l
	}
	return append(l, s)
}

func forgetIn(k *kubeFile, drop map[string][]string, now time.Time) (string, error) {
	writing, unlock, err := lockKube(k)
	if err != nil {
		return "", err
	}
	defer unlock()
	text := k.text
	for _, list := range []string{"contexts", "clusters", "users"} {
		if len(drop[list]) == 0 {
			continue
		}
		if text, err = kubeconf.Remove(text, list, drop[list]); err != nil {
			return "", err
		}
	}
	// kubectl must read the rest exactly as before.
	_, after, err := readKube(text)
	if err != nil {
		return "", err
	}
	_, before, err := readKube(k.text)
	if err != nil {
		return "", err
	}
	for list, names := range drop {
		l, _ := before[list].([]any)
		var keep []any
		for _, x := range l {
			if m, _ := x.(map[string]any); !contains(names, fmt.Sprint(m["name"])) {
				keep = append(keep, x)
			}
		}
		before[list] = keep
	}
	for _, m := range []map[string]any{before, after} {
		for _, list := range []string{"contexts", "clusters", "users"} {
			if l, _ := m[list].([]any); len(l) == 0 {
				m[list] = nil
			}
		}
	}
	if !reflect.DeepEqual(before, after) {
		return "", errors.New("kubectl would read the rest of it differently")
	}
	backup := fmt.Sprintf("%s.before-ocluso-%s", k.real, now.Format("20060102-150405"))
	f, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(k.text)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(backup)
		return "", err
	}
	writing.Lock()
	err = rcscan.ReplaceFile(k.real, k.text, text)
	writing.Unlock()
	if err != nil {
		os.Remove(backup)
		return "", err
	}
	k.text = text
	return backup, nil
}

// offerForget names the local clusters that are gone, and at a terminal
// asks to take them out. It reports whether a file changed.
func (a *App) offerForget(files []*kubeFile, users []*kubeUser, ask bool) (bool, error) {
	gone := goneLocal(files, users)
	if len(gone) == 0 {
		return false, nil
	}
	var names []string
	for _, g := range gone {
		names = append(names, g.context)
	}
	a.printf("Test clusters on this computer that are not running now: %s\n", printable(strings.Join(names, ", ")))
	if !ask {
		a.printf("  To take them out of kubeconfig, run ocluso kube move in a terminal: it asks first, and keeps a copy.\n\n")
		return false, nil
	}
	if !a.confirm("Take them out of kubeconfig, with their logins? A copy of the file is kept first.") {
		a.printf("\n")
		return false, nil
	}
	copies, err := forgetKube(files, gone, a.Now())
	for _, c := range copies {
		a.printf("  Taken out. The file as it was: %s (delete it once all is well: it holds the old logins)\n", printable(tilde(c)))
	}
	if len(copies) > 0 {
		a.audit(audit.Entry{Event: "edit", Via: "cli", Result: "Kubernetes contexts of clusters that are gone taken out of kubeconfig: " + strings.Join(names, ", ")})
	}
	a.printf("\n")
	return len(copies) > 0, err
}
