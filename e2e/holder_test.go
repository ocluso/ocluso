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

	"github.com/DeeAjayi/ocluso/internal/holder"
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
	asked   []string
}

func newHolderBox(t *testing.T) *holderBox {
	s := newSandbox(t)
	dir, err := os.MkdirTemp("", "hb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	b := &holderBox{sandbox: s, store: &mapStore{m: map[string]holder.Item{}}, sock: filepath.Join(dir, "holder.sock")}
	srv := &holder.Server{
		Store: b.store,
		Check: func(c *net.UnixConn) (int, error) { return 1, nil },
		Confirm: func(_ int, what string) error {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.asked = append(b.asked, what)
			if b.decline {
				return errors.New("the Touch ID prompt was declined")
			}
			return nil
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
	return b
}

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
	must(t, code != 0 && strings.Contains(out, "key holder") && !strings.Contains(out, "got:4"), "run with a held key: %s", out)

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
