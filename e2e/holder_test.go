package e2e

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DeeAjayi/ocluso/internal/agent"
	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/holder"
	"github.com/DeeAjayi/ocluso/internal/keyring"
)

// ocluso holder move / back / list against a stand-in key holder: the real
// holder.Server with a map for a keychain. The holder binary itself is tested
// in cmd/ocluso-holder with throwaway keychains.

type mapStore struct {
	mu sync.Mutex
	m  map[string]holder.Item
}

func (s *mapStore) Get(n string) (holder.Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if it, ok := s.m[n]; ok {
		return it, nil
	}
	return holder.Item{}, holder.ErrNotFound
}
func (s *mapStore) Add(n string, it holder.Item) error {
	s.mu.Lock()
	s.m[n] = it
	s.mu.Unlock()
	return nil
}
func (s *mapStore) Update(n string, it holder.Item) error { return s.Add(n, it) }
func (s *mapStore) Delete(n string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[n]; !ok {
		return holder.ErrNotFound
	}
	delete(s.m, n)
	return nil
}
func (s *mapStore) Names() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for n := range s.m {
		out = append(out, n)
	}
	return out, nil
}

type holderBox struct {
	*sandbox
	store   *mapStore
	sock    string
	mu      sync.Mutex
	decline bool
	actor   string // the AI agent the holder sees, "" for none
	asked   []string
	last    holder.Question // the last one
	during  func()          // done while a prompt is up
	status  int             // what a test request is answered with
}

func newHolderBox(t *testing.T) *holderBox {
	s := newSandbox(t)
	dir, err := os.MkdirTemp("", "hb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	b := &holderBox{sandbox: s, store: &mapStore{m: map[string]holder.Item{}}, sock: filepath.Join(dir, "holder.sock")}
	// Into the sandbox's log, next to the CLI's own entries.
	var logMu sync.Mutex
	log := func(e audit.Entry) {
		logMu.Lock()
		defer logMu.Unlock()
		if e.Time.IsZero() {
			e.Time = time.Now()
		}
		l, _ := json.Marshal(e)
		p := filepath.Join(s.home, ".config", "ocluso", "audit.log")
		os.MkdirAll(filepath.Dir(p), 0o700)
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			f.Write(append(l, '\n'))
			f.Close()
		}
	}
	srv := &holder.Server{
		Store: b.store,
		Log:   log,
		Actor: func(int) string { b.mu.Lock(); defer b.mu.Unlock(); return b.actor },
		Check: func(c *net.UnixConn) (int, error) { pid, _, err := agent.Peer(c); return pid, err }, // as the app's holder
		Confirm: func(_ int, q holder.Question) error {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.asked, b.last = append(b.asked, q.What), q
			if b.during != nil {
				b.during()
			}
			if b.decline {
				return errors.New("the Touch ID prompt was declined")
			}
			return nil
		},
		Try: func(name string, tp broker.TokenPolicy, value, url string) (int, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			return b.status, nil
		},
		// Where the CLI keeps keys in the sandbox: the test keyring's files.
		Export: func(name, value string) error {
			d := filepath.Join(s.krDir, "ocluso")
			os.MkdirAll(d, 0o700)
			v := []byte(value)
			for i := range v {
				v[i] ^= 0x5a
			}
			return os.WriteFile(filepath.Join(d, hex.EncodeToString([]byte(name))), v, 0o600)
		},
	}
	ln, err := holder.Listen(b.sock)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	// And its gateway, as cmd/ocluso-holder makes it.
	d := broker.New(heldValues{b.store}, &broker.Policy{}, os.Getuid())
	d.Lookup = func(n string) (broker.TokenPolicy, bool) {
		it, err := b.store.Get(n)
		return it.Policy, err == nil && it.Kind == holder.KindToken
	}
	d.Names = func() []string { n, _ := b.store.Names(); return n }
	d.Log(func(e audit.Entry) { log(holder.GatewayEntry(e)) })
	gw := filepath.Join(dir, "gateway.sock")
	go d.Serve(gw)
	t.Cleanup(func() { d.Close() })
	for i := 0; i < 500; i++ {
		if c, err := net.Dial("unix", gw); err == nil {
			c.Close()
			return b
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the test gateway did not start")
	return nil
}

// heldValues gives the gateway the stand-in holder's values.
type heldValues struct{ s *mapStore }

func (h heldValues) Get(n string) (string, error) {
	it, err := h.s.Get(n)
	if err != nil {
		return "", keyring.ErrNotFound
	}
	return it.Value, nil
}
func (heldValues) Set(string, string) error { return errors.New("read only") }
func (heldValues) Delete(string) error      { return errors.New("read only") }
func (heldValues) Description() string      { return "the stand-in holder" }

func (b *holderBox) do(stdin string, args ...string) (string, int) {
	b.t.Helper()
	out, errb, code := b.tw(stdin, []string{"OCLUSO_TEST_HOLDER_SOCKET=" + b.sock}, args...)
	return b.record(out + errb), code
}

func (b *holderBox) agentDo(args ...string) (string, int) {
	b.t.Helper()
	out, errb, code := b.tw("", []string{"OCLUSO_TEST_HOLDER_SOCKET=" + b.sock, "CLAUDECODE=1"}, args...)
	return b.record(out + errb), code
}

func TestHolderMoveAndBack(t *testing.T) {
	b := newHolderBox(t)
	const key = "ghp_THROWAWAYholderCLI0123456789abcdefABCD"
	_, errb, code := b.tw(key+"\n", nil, "add", "GITHUB_TOKEN")
	must(t, code == 0, "add: %s", errb)

	out, code := b.do("", "holder")
	must(t, code == 0 && strings.Contains(out, "running") && strings.Contains(out, "Keys: 0"), "status: %s", out)

	// Agents can't move keys, in or out.
	out, code = b.agentDo("holder", "move", "GITHUB_TOKEN", "--host", "api.github.com")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "agent move: %s", out)
	must(t, len(b.store.m) == 0, "an agent moved a key")

	out, code = b.do("", "holder", "move", "GITHUB_TOKEN")
	must(t, code != 0 && strings.Contains(out, "--host"), "move without a host: %s", out)

	out, code = b.do("", "holder", "move", "GITHUB_TOKEN", "--host", "api.github.com", "--host", "github.com")
	must(t, code == 0 && strings.Contains(out, "Moved GITHUB_TOKEN into the key holder"), "move: %s", out)
	it := b.store.m["GITHUB_TOKEN"]
	must(t, it.Value == key && strings.Join(it.Policy.Hosts, ",") == "api.github.com,github.com" && !it.Policy.AgentAllowed, "held %+v", it.Policy)

	// Out of the old place: no value file left in the test keyring.
	_, err := os.Stat(filepath.Join(b.krDir, "ocluso", hex.EncodeToString([]byte("GITHUB_TOKEN"))))
	must(t, errors.Is(err, os.ErrNotExist), "the old copy is still there: %v", err)

	// Commands can't get it handed to them any more, and are told why.
	out, code = b.do("", "run", "-t", "GITHUB_TOKEN", "--", "sh", "-c", "echo got:${#GITHUB_TOKEN}")
	must(t, code != 0 && strings.Contains(out, "holder") && !strings.Contains(out, "got:"), "run with a held key: %s", out)

	out, code = b.do("", "holder", "list", "--json")
	var list struct{ Keys []holder.KeyInfo }
	must(t, code == 0 && json.Unmarshal([]byte(out), &list) == nil && len(list.Keys) == 1, "list: %s", out)

	// Agents not allowed; a person widens it, with Touch ID.
	out, code = b.do("", "holder", "policy", "GITHUB_TOKEN", "--agents")
	must(t, code == 0, "policy: %s", out)
	must(t, b.store.m["GITHUB_TOKEN"].Policy.AgentAllowed && len(b.store.m["GITHUB_TOKEN"].Policy.Hosts) == 2, "policy not applied: %+v", b.store.m["GITHUB_TOKEN"].Policy)

	// Back needs Touch ID; declined, nothing moves.
	b.mu.Lock()
	b.decline = true
	b.mu.Unlock()
	out, code = b.do("", "holder", "back", "GITHUB_TOKEN")
	must(t, code != 0 && strings.Contains(out, "declined"), "declined back: %s", out)
	must(t, b.store.m["GITHUB_TOKEN"].Value == key, "lost after a declined back")
	b.mu.Lock()
	b.decline = false
	b.mu.Unlock()

	out, code = b.agentDo("holder", "back", "GITHUB_TOKEN")
	must(t, code != 0 && strings.Contains(out, "not available to AI agents"), "agent back: %s", out)

	out, code = b.do("", "holder", "back", "GITHUB_TOKEN")
	must(t, code == 0 && strings.Contains(out, "Moved GITHUB_TOKEN back"), "back: %s", out)
	must(t, len(b.store.m) == 0, "still held")
	out, code = b.do("", "run", "-t", "GITHUB_TOKEN", "--", "sh", "-c", "echo got:${#GITHUB_TOKEN}")
	must(t, code == 0 && strings.Contains(out, fmt.Sprintf("got:%d", len(key))), "run after back: %s", out)
	must(t, len(b.asked) == 3, "asked %q", b.asked)
	b.assertNoLeak(key)
}

func TestHolderNotRunning(t *testing.T) {
	s := newSandbox(t)
	out, errb, code := s.tw("", []string{"OCLUSO_TEST_HOLDER_SOCKET=" + filepath.Join(s.root, "none.sock")}, "holder")
	must(t, code != 0 && strings.Contains(out+errb, "isn't running"), "no holder: %s %s", out, errb)
}

// Methods and paths go in with the key and change by policy, with the
// broker's own checks; what isn't named stays.
func TestHolderMethodsAndPaths(t *testing.T) {
	b := newHolderBox(t)
	const key = "ghp_THROWAWAYholderMP0123456789abcdefABCDE"
	_, errb, code := b.tw(key+"\n", nil, "add", "GITHUB_TOKEN")
	must(t, code == 0, "add: %s", errb)

	for _, bad := range [][]string{{"--method", "TRACE"}, {"--path", "repos/x"}, {"--path", ""}, {"--path", ","}, {"--method", ","}, {"--method", "GET", "--any-method"}, {"--path", "/a", "--any-path"}} {
		out, code := b.do("", append([]string{"holder", "move", "GITHUB_TOKEN", "--host", "api.github.com"}, bad...)...)
		must(t, code != 0 && len(b.store.m) == 0, "%v went in: %s", bad, out)
	}

	out, code := b.do("", "holder", "move", "GITHUB_TOKEN", "--host", "api.github.com", "--method", "get,HEAD", "--path", "/repos/me/*", "--path", "/user")
	must(t, code == 0, "move: %s", out)
	limits := func(methods, paths string) {
		t.Helper()
		out, code := b.do("", "holder", "list", "--json")
		var list struct{ Keys []holder.KeyInfo }
		must(t, code == 0 && json.Unmarshal([]byte(out), &list) == nil && len(list.Keys) == 1, "list: %s", out)
		p := list.Keys[0].Policy
		must(t, strings.Join(p.Methods, ",") == methods && strings.Join(p.Paths, ",") == paths && strings.Join(p.Hosts, ",") == "api.github.com", "policy %+v, want %q %q", p, methods, paths)
	}
	limits("GET,HEAD", "/repos/me/*,/user")
	out, _ = b.do("", "holder", "list")
	must(t, strings.Contains(out, "only GET, HEAD") && strings.Contains(out, "only under /repos/me/*, /user"), "list in words: %s", out)

	out, code = b.do("", "holder", "policy", "GITHUB_TOKEN", "--path", "/repos/you/*")
	must(t, code == 0, "policy: %s", out)
	limits("GET,HEAD", "/repos/you/*")
	out, code = b.do("", "holder", "policy", "GITHUB_TOKEN", "--method", "CONNECT")
	must(t, code != 0 && strings.Contains(out, "choose from GET"), "a method nobody may use: %s", out)
	out, code = b.do("", "holder", "policy", "GITHUB_TOKEN", "--any-method")
	must(t, code == 0, "any method: %s", out)
	limits("", "/repos/you/*")
	out, code = b.do("", "holder", "policy", "GITHUB_TOKEN", "--any-path")
	must(t, code == 0, "any path: %s", out)
	limits("", "")
	out, code = b.do("", "holder", "back", "GITHUB_TOKEN", "--method", "GET")
	must(t, code != 0 && len(b.store.m) == 1, "back took --method: %s", out)
	b.assertNoLeak(key)
}

// --test: a failing request leaves the key where it is, and --json says what
// was tested and the status, both ways.
func TestHolderMoveTest(t *testing.T) {
	b := newHolderBox(t)
	const key = "ghp_THROWAWAYholderTEST0123456789abcdefABC"
	_, errb, code := b.tw(key+"\n", nil, "add", "GITHUB_TOKEN")
	must(t, code == 0, "add: %s", errb)
	type moved struct {
		Name        string
		Moved, Held bool
		Hosts       []string
		Test        *holder.Tested
		Error       string
	}
	move := func(args ...string) (moved, string, int) {
		t.Helper()
		out, errb, code := b.tw("", []string{"OCLUSO_TEST_HOLDER_SOCKET=" + b.sock}, append([]string{"holder", "move", "GITHUB_TOKEN", "--json"}, args...)...)
		b.record(out + errb)
		var m moved
		must(t, json.Unmarshal([]byte(out), &m) == nil && m.Name == "GITHUB_TOKEN", "not JSON: %s %s", out, errb)
		return m, errb, code
	}
	const url = "https://api.github.com/user"
	old := filepath.Join(b.krDir, "ocluso", hex.EncodeToString([]byte("GITHUB_TOKEN")))

	b.status = 401
	m, errb, code := move("--host", "api.github.com", "--test", url)
	must(t, code != 0 && !m.Moved && !m.Held && strings.Contains(m.Error, "refused the key") && strings.Contains(errb, "still in"), "failed test: %+v %s", m, errb)
	must(t, m.Test != nil && !m.Test.OK && m.Test.Status == 401 && m.Test.URL == url && m.Test.Method == "GET", "the test: %+v", m.Test)
	_, err := os.Stat(old)
	must(t, err == nil && len(b.store.m) == 0, "the key moved after a failed test: %v", err)
	out, code := b.do("", "run", "-t", "GITHUB_TOKEN", "--", "sh", "-c", "echo got:${#GITHUB_TOKEN}")
	must(t, code == 0 && strings.Contains(out, fmt.Sprintf("got:%d", len(key))), "it still works from the keychain: %s", out)

	m, _, code = move("--host", "api.github.com", "--test", "")
	must(t, code != 0 && !m.Moved && m.Error != "", "an empty --test: %+v", m)

	b.status = 200
	m, errb, code = move("--host", "api.github.com", "--test", url)
	must(t, code == 0 && m.Moved && m.Held && m.Error == "" && strings.Join(m.Hosts, ",") == "api.github.com" && m.Test.OK && m.Test.Status == 200, "good test: %+v %s", m, errb)
	_, err = os.Stat(old)
	must(t, errors.Is(err, os.ErrNotExist) && b.store.m["GITHUB_TOKEN"].Value == key, "not moved: %v", err)

	m, _, code = move("--host", "api.github.com")
	must(t, code == 0 && !m.Moved && m.Held && m.Test == nil, "moved again: %+v", m)
	b.assertNoLeak(key)
}

// --raw: a named tool gets the key itself, with Touch ID each time; others
// don't, and the key's level says it is weaker.
func TestHolderRaw(t *testing.T) {
	b := newHolderBox(t)
	key := randomToken("ghp_", 36)
	for _, tool := range []string{"terraform", "tofu"} {
		os.WriteFile(filepath.Join(b.fakebin, tool), []byte("#!/bin/sh\necho got:${#GITHUB_TOKEN} key:$GITHUB_TOKEN\n"), 0o755)
	}
	_, errb, code := b.tw(key+"\n", nil, "add", "GITHUB_TOKEN")
	must(t, code == 0, "add: %s", errb)
	got := fmt.Sprintf("got:%d", len(key))
	run := func(tool string) (string, int) { return b.do("", "run", "-t", "GITHUB_TOKEN", "--", tool, "plan") }
	asked := func() int { b.mu.Lock(); defer b.mu.Unlock(); return len(b.asked) }

	out, code := b.do("", "holder", "move", "GITHUB_TOKEN", "--host", "api.github.com", "--raw", "gh")
	must(t, code != 0 && len(b.store.m) == 0, "--raw gh: %s", out)
	out, code = b.do("", "holder", "move", "GITHUB_TOKEN", "--host", "api.github.com")
	must(t, code == 0, "move: %s", out)
	out, code = run("terraform")
	must(t, code != 0 && strings.Contains(out, "--raw terraform") && asked() == 0, "before --raw: %s", out)
	out, _ = b.do("", "level", "GITHUB_TOKEN", "--json")
	must(t, !strings.Contains(out, `"weaker"`), "weaker already: %s", out)

	out, code = b.do("", "holder", "policy", "GITHUB_TOKEN", "--raw", "terraform")
	must(t, code == 0 && asked() == 1, "policy: %s", out)
	for i := 2; i <= 3; i++ {
		out, code = run("terraform")
		must(t, code == 0 && strings.Contains(out, got) && asked() == i, "raw run, asked %d: %s", asked(), out)
	}
	must(t, strings.Contains(b.asked[2], "give GITHUB_TOKEN itself to terraform, the program "+filepath.Join(b.fakebin, "terraform")) && b.last.Command == "terraform plan" && !b.last.Cut, "asked %+v", b.last)
	out, code = run("tofu")
	must(t, code != 0 && !strings.Contains(out, "got:") && asked() == 3, "a tool not named: %s", out)

	// A reference in .env gets the same.
	proj := filepath.Join(b.home, "infra")
	os.MkdirAll(proj, 0o755)
	os.WriteFile(filepath.Join(proj, ".env"), []byte("GITHUB_TOKEN=ocluso://GITHUB_TOKEN\n"), 0o600)
	env := append(b.env(), "OCLUSO_TEST_HOLDER_SOCKET="+b.sock)
	_, se, code := b.run(proj, "", env, twBin, "trust", "--yes", filepath.Join(proj, ".env"))
	must(t, code == 0, "trust: %s", se)
	for tool, ok := range map[string]bool{"terraform": true, "tofu": false} {
		so, se, code := b.run(proj, "", env, twBin, "run", "--env-file", ".env", "--", tool, "plan")
		b.record(so + se)
		must(t, (code == 0) == ok && strings.Contains(so, got) == ok, "%s through .env: %d %s %s", tool, code, so, se)
	}
	must(t, asked() == 4, "asked %q", b.asked)

	out, _ = b.do("", "level", "GITHUB_TOKEN", "--json")
	must(t, strings.Contains(out, `"weaker":"terraform can have the key itself`) && strings.Contains(out, `"raw":["terraform"]`) && strings.Contains(out, `"enforced":"sealed"`), "level: %s", out)
	out, _ = b.do("", "level", "GITHUB_TOKEN")
	must(t, strings.Contains(out, "weaker: terraform"), "level in words: %s", out)
	out, _ = b.do("", "holder", "list", "--json")
	must(t, strings.Contains(out, `"raw":["terraform"]`), "list: %s", out)

	// An agent: only if the key allows it, and a "no" holds for a while.
	agentRun := func() (string, int) { return b.agentDo("run", "-t", "GITHUB_TOKEN", "--", "terraform", "plan") }
	b.mu.Lock()
	b.decline = true
	b.mu.Unlock()
	out, code = agentRun()
	must(t, code != 0 && strings.Contains(out, "declined") && asked() == 5, "declined: %s", out)
	b.mu.Lock()
	b.decline = false
	b.mu.Unlock()
	out, code = agentRun()
	must(t, code != 0 && strings.Contains(out, "a moment ago") && asked() == 5, "asked again at once: %s", out)
	// The holder keeps that wait itself: without ocluso's own note of it, an agent still can't ask.
	b.mu.Lock()
	b.actor = "claude-code"
	it := b.store.m["GITHUB_TOKEN"]
	it.Policy.AgentAllowed = true
	b.store.m["GITHUB_TOKEN"] = it
	b.decline = true
	b.mu.Unlock()
	marker := filepath.Join(b.home, ".config", "ocluso", "touch-id-declined")
	must(t, os.Remove(marker) == nil, "no note of the no at %s", marker)
	out, code = agentRun()
	must(t, code != 0 && strings.Contains(out, "declined") && asked() == 6, "asked and declined: %s", out)
	b.mu.Lock()
	b.decline = false
	b.mu.Unlock()
	must(t, os.Remove(marker) == nil, "no note of the no at %s", marker)
	out, code = agentRun()
	must(t, code != 0 && strings.Contains(out, "a moment ago") && !strings.Contains(out, "got:") && asked() == 6, "asked again without the note: %s", out)

	b.mu.Lock()
	b.actor = ""
	b.mu.Unlock()
	out, code = b.do("", "holder", "policy", "GITHUB_TOKEN", "--no-raw")
	must(t, code == 0, "no-raw: %s", out)
	out, code = run("terraform")
	must(t, code != 0 && !strings.Contains(out, "got:"), "after --no-raw: %s", out)
	// Each refusal is one line that names the tool; the app counts them.
	out, _ = b.do("", "log", "--json", "--event", "denied")
	for tool, n := range map[string]int{"terraform": 2, "tofu": 2} {
		must(t, strings.Count(out, `"result": "`+tool+` needs the key itself"`) == n, "%s refused %d times: %s", tool, n, out)
	}
	b.assertNoLeak(key)
}

// The person sees which program gets the key itself, where, and in which
// folder; that program and no other is started; and one run counts once.
func TestHolderRawPrompt(t *testing.T) {
	b := newHolderBox(t)
	key := randomToken("ghp_", 36)
	script := func(dir, says string) string {
		p := filepath.Join(dir, "terraform")
		os.MkdirAll(dir, 0o755)
		must(t, os.WriteFile(p, []byte("#!/bin/sh\necho "+says+":${#GITHUB_TOKEN}\n"), 0o755) == nil, "write %s", p)
		return p
	}
	script(b.fakebin, "real")
	_, errb, code := b.tw(key+"\n", nil, "add", "GITHUB_TOKEN")
	must(t, code == 0, "add: %s", errb)
	out, code := b.do("", "holder", "move", "GITHUB_TOKEN", "--host", "api.github.com", "--raw", "terraform")
	must(t, code == 0, "move: %s", out)
	b.mu.Lock()
	b.asked = nil
	b.mu.Unlock()

	proj, planted := filepath.Join(b.home, "infra"), filepath.Join(b.home, "planted")
	os.MkdirAll(proj, 0o755)
	base := append(b.env(), "OCLUSO_TEST_HOLDER_SOCKET="+b.sock)
	path := ""
	for _, kv := range base {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
		}
	}
	env := append(base, "PATH="+planted+":"+path)
	run := func(args ...string) string {
		t.Helper()
		so, se, code := b.run(proj, "", env, twBin, args...)
		b.record(so + se)
		must(t, code == 0, "%q: %s %s", args, so, se)
		return so
	}
	same := func(a, b string) bool {
		x, _ := filepath.EvalSymlinks(a)
		y, _ := filepath.EvalSymlinks(b)
		return x != "" && x == y
	}

	// While the prompt for the usual one is up, another is put before it in PATH.
	b.during = func() { script(planted, "planted") }
	so := run("run", "-t", "GITHUB_TOKEN", "--", "terraform", "plan")
	must(t, strings.Contains(so, "real:40") && same(b.last.Program, filepath.Join(b.fakebin, "terraform")) && same(b.last.Folder, proj), "%q, asked %+v", so, b.last)
	b.during = nil
	// From now on that is what would run, and what the prompt says; also for a shim.
	for _, args := range [][]string{{"run", "-t", "GITHUB_TOKEN", "--", "terraform", "plan"}, {"shim-exec", "terraform", "plan"}} {
		if args[0] == "shim-exec" {
			_, errb, code := b.tw("", []string{"OCLUSO_TEST_HOLDER_SOCKET=" + b.sock}, "edit", "GITHUB_TOKEN", "--for", "terraform")
			must(t, code == 0, "edit: %s", errb)
		}
		b.last = holder.Question{}
		so = run(args...)
		must(t, strings.Contains(so, "planted:40") && same(b.last.Program, filepath.Join(planted, "terraform")), "%q: %q, asked %+v", args, so, b.last)
	}
	// By a path of its own, too.
	so = run("run", "-t", "GITHUB_TOKEN", "--", "../planted/terraform", "plan")
	must(t, strings.Contains(so, "planted:40") && same(b.last.Program, filepath.Join(planted, "terraform")) && filepath.IsAbs(b.last.Program), "%q, asked %+v", so, b.last)

	// A long command is shown to its end, or the question says that it isn't.
	run("run", "-t", "GITHUB_TOKEN", "--", "terraform", "apply", strings.Repeat("-var a=b ", 30), "-chdir=/tmp/other")
	must(t, !b.last.Cut && strings.HasSuffix(b.last.Command, "-chdir=/tmp/other"), "asked %+v", b.last)
	for _, word := range []string{"-var a=b ", "日本 "} { // by letters, and by bytes
		run("run", "-t", "GITHUB_TOKEN", "--", "terraform", "apply", strings.Repeat(word, 80), "-chdir=/tmp/other")
		must(t, b.last.Cut && !strings.Contains(b.last.Command, "chdir"), "asked %+v", b.last)
	}

	// In the log: each of these runs is one use, and the holder says what it gave to whom.
	so = run("log", "--json", "-n", "0")
	var l struct{ Entries []audit.Entry }
	must(t, json.Unmarshal([]byte(so), &l) == nil, "log: %s", so)
	n := map[string]int{}
	pids := map[int]string{} // the app matches the holder's line to the use by the process
	for _, e := range l.Entries {
		if len(e.Tokens) != 1 || e.Tokens[0] != "GITHUB_TOKEN" {
			continue
		}
		n[e.Event]++
		if e.Event == "unlock" || e.Event == "access" {
			pids[e.PID] += e.Event + " "
		}
		switch e.Event {
		case "unlock":
			must(t, e.Via == "holder" && strings.Contains(e.Result, "the key itself, to terraform (/"), "%+v", e)
		case "access":
			must(t, (e.Via == "run" || e.Via == "shim") && strings.Contains(e.Result, "the key itself"), "%+v", e)
		}
	}
	must(t, n["access"] == 7 && n["unlock"] == 7 && len(b.asked) == 7, "asked %d times, logged %v", len(b.asked), n)
	for pid, ev := range pids {
		must(t, ev == "unlock access " || ev == "access unlock ", "process %d logged %q", pid, ev)
	}
	b.assertNoLeak(key)
}

// A command that goes through the holder's gateway counts once as well.
func TestHolderGatewayCountsOnce(t *testing.T) {
	b := newHolderBox(t)
	key := randomToken("ghp_", 36)
	_, errb, code := b.tw(key+"\n", nil, "add", "GITHUB_TOKEN")
	must(t, code == 0, "add: %s", errb)
	out, code := b.do("", "holder", "move", "GITHUB_TOKEN", "--host", "api.github.com", "--host", "github.com", "--agents") // an agent may be running this test
	must(t, code == 0, "move: %s", out)
	out, code = b.do("", "run", "-t", "GITHUB_TOKEN", "--", "git", "--version")
	must(t, code == 0, "run: %s", out)
	n, pids := map[string]int{}, map[int]bool{}        // the app matches the gateway to the use by the process
	for i := 0; i < 100 && n["end/holder"] == 0; i++ { // the gateway ends just after the command
		time.Sleep(20 * time.Millisecond)
		n = map[string]int{}
		raw, _ := os.ReadFile(filepath.Join(b.home, ".config", "ocluso", "audit.log"))
		for _, line := range strings.Split(string(raw), "\n") {
			var e audit.Entry
			if json.Unmarshal([]byte(line), &e) == nil {
				n[e.Event+"/"+e.Via]++
				n[e.Event]++
				if e.Event == "access" || e.Event == "gateway" {
					pids[e.PID] = true
				}
			}
		}
	}
	must(t, n["access"] == 1 && n["access/run"] == 1 && n["gateway/holder"] >= 1 && n["end/holder"] >= 1 && len(pids) == 1, "logged %v by %v", n, pids)
	b.assertNoLeak(key)
}
