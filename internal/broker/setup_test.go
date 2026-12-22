package broker

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// rigRunner runs our root scripts against the rig's stand-ins. The install
// script itself needs a real Mac and root (sysadminctl, launchctl), so it is
// stood in for by its step lines, or by a failure in step failAt.
func (r *scriptRig) runner(failAt string) Runner {
	return func(script string, stdin io.Reader, stdout, stderr io.Writer) error {
		if strings.Contains(script, "# ocluso broker: run the daemon as its own user") {
			for _, s := range []string{"user", "files", "keychain", "daemon"} {
				io.WriteString(stdout, "== "+s+": words\n")
				if s == failAt {
					io.WriteString(stderr, "sysadminctl: no\n")
					return &exec.ExitError{}
				}
			}
			return os.WriteFile(r.plan.Policy, []byte(`{"tokens": {"KEEP": {"hosts": ["keep.example"]}}}`), 0o644)
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"FAKE=" + r.dir, "PATH=" + filepath.Join(r.dir, "bin") + ":" + os.Getenv("PATH"), "HOME=" + r.dir, "IN_SUDO=1", "FAIL_DUMP=" + os.Getenv("FAIL_DUMP"), "EMPTY_DUMP=" + os.Getenv("EMPTY_DUMP")}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
		return cmd.Run()
	}
}

func progress(t *testing.T, out string) []Progress {
	t.Helper()
	var ps []Progress
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var p Progress
		if err := json.Unmarshal(sc.Bytes(), &p); err != nil {
			t.Fatalf("not a JSON line: %q", sc.Text())
		}
		ps = append(ps, p)
	}
	return ps
}

func TestSetupDoesItAllInOneGo(t *testing.T) {
	r := newScriptRig(t)
	r.plan.Policy = filepath.Join(r.dir, "broker.json")
	req := SetupRequest{V: 1, OwnerUID: 501, Keys: []SetupKey{
		{Name: "GH", ValueHex: hex.EncodeToString([]byte(awkward)), Policy: TokenPolicy{Hosts: []string{"api.github.com"}, Methods: []string{"GET"}}},
		{Name: "AI", ValueHex: hex.EncodeToString([]byte("sk-plain")), Policy: TokenPolicy{Hosts: []string{"api.openai.com"}, AgentAllowed: true}},
	}}
	var out strings.Builder
	if err := Setup(r.plan, req, &out, r.runner("")); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "sk-plain") || strings.Contains(out.String(), req.Keys[1].ValueHex) {
		t.Fatal("progress carried a value")
	}
	var seen []string
	ps := progress(t, out.String())
	for _, p := range ps {
		if p.State == "done" {
			seen = append(seen, p.Step+p.Key)
		}
	}
	if strings.Join(seen, ",") != "user,files,keychain,daemon,policy,keyGH,keyAI" {
		t.Errorf("steps done: %v", seen)
	}
	last := ps[len(ps)-1]
	if !last.Done || len(last.Moved) != 2 || len(last.Failed) != 0 {
		t.Errorf("last line: %+v", last)
	}
	for name, want := range map[string]string{"GH": awkward, "AI": "sk-plain"} {
		if got, _ := r.get("ocluso.keychain-db", name); got != want {
			t.Errorf("%s in the daemon's keychain is %q", name, got)
		}
	}
	p, err := Load(r.plan.Policy)
	if err != nil || len(p.Tokens) != 3 || p.Tokens["GH"].Methods[0] != "GET" || p.Tokens["KEEP"].Hosts[0] != "keep.example" {
		t.Errorf("policy: %+v %v", p, err)
	}
	if fi, _ := os.Stat(r.plan.Policy); fi.Mode().Perm() != 0o644 {
		t.Errorf("policy mode %v", fi.Mode())
	}

	// And back: read the keys out, then remove the daemon.
	r.plan.Names = []string{"GH", "AI", "NEVER"}
	keys, err := ReadKeys(r.plan, r.runner(""))
	if err != nil || len(keys) != 2 || keys["GH"] != req.Keys[0].ValueHex || keys["AI"] != req.Keys[1].ValueHex {
		t.Fatalf("read back: %v %v", keys, err)
	}
	os.WriteFile(r.plan.PlistPath, nil, 0o644)
	if err := Remove(r.plan, r.runner("")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.plan.PlistPath); err == nil {
		t.Error("the daemon is still there")
	}
}

func TestSetupStopsAtAFailedStep(t *testing.T) {
	r := newScriptRig(t)
	req := SetupRequest{V: 1, OwnerUID: 501, Keys: []SetupKey{{Name: "GH", ValueHex: "6768", Policy: TokenPolicy{Hosts: []string{"api.github.com"}}}}}
	var out strings.Builder
	if err := Setup(r.plan, req, &out, r.runner("keychain")); err == nil {
		t.Fatal("a failed install went on")
	}
	ps := progress(t, out.String())
	last := ps[len(ps)-1]
	if last.Step != "keychain" || last.State != "failed" || !strings.Contains(last.Error, "sysadminctl: no") {
		t.Errorf("last line: %+v", last)
	}
	if _, there := r.get("ocluso.keychain-db", "GH"); there {
		t.Error("a key moved after a failed step")
	}
}

func TestSetupRequestValidate(t *testing.T) {
	good := SetupKey{Name: "GH", ValueHex: "6768", Policy: TokenPolicy{Hosts: []string{"api.github.com"}}}
	for what, req := range map[string]SetupRequest{
		"another version":       {V: 2, OwnerUID: 501},
		"root as the owner":     {V: 1, OwnerUID: 0},
		"a bad name":            {V: 1, OwnerUID: 501, Keys: []SetupKey{{Name: "a b", ValueHex: "6768", Policy: good.Policy}}},
		"uppercase hex":         {V: 1, OwnerUID: 501, Keys: []SetupKey{{Name: "GH", ValueHex: "6A", Policy: good.Policy}}},
		"odd hex":               {V: 1, OwnerUID: 501, Keys: []SetupKey{{Name: "GH", ValueHex: "676", Policy: good.Policy}}},
		"no value":              {V: 1, OwnerUID: 501, Keys: []SetupKey{{Name: "GH", Policy: good.Policy}}},
		"a key twice":           {V: 1, OwnerUID: 501, Keys: []SetupKey{good, good}},
		"a policy with no host": {V: 1, OwnerUID: 501, Keys: []SetupKey{{Name: "GH", ValueHex: "6768"}}},
		"a shell in the hex":    {V: 1, OwnerUID: 501, Keys: []SetupKey{{Name: "GH", ValueHex: "67 ; rm -rf /", Policy: good.Policy}}},
	} {
		if req.Validate() == nil {
			t.Errorf("accepted %s", what)
		}
	}
	if err := (SetupRequest{V: 1, OwnerUID: 501, Keys: []SetupKey{good}}).Validate(); err != nil {
		t.Error(err)
	}
}

// The root half looks in the keychain itself: it removes nothing while a key
// is there that the caller didn't name as back, whatever goes wrong in looking.
func TestRemoveRefusesWhileAKeyIsLeft(t *testing.T) {
	for what, c := range map[string]struct {
		names []string
		env   string
		item  string // besides A
		want  string // in the error; "" = removed
	}{
		"all back":                    {names: []string{"A"}},
		"a key nobody named":          {names: []string{"A"}, item: "LOST", want: "LOST"},
		"nothing named":               {want: "A"},
		"an item without a name":      {names: []string{"A"}, item: "sp ace", want: "one without a name"},
		"the list fails":              {names: []string{"A"}, env: "FAIL_DUMP=1", want: "could not be listed"},
		"the list reads as empty":     {env: "EMPTY_DUMP=1", want: "still holds something"},
		"empty list, a key not named": {names: []string{"A"}, item: "LOST", env: "EMPTY_DUMP=1", want: "still holds something"},
	} {
		r := newScriptRig(t)
		r.put("ocluso.keychain-db", "A", "one")
		if c.item != "" {
			r.put("ocluso.keychain-db", c.item, "only-copy")
		}
		must(t, os.WriteFile(r.plan.PlistPath, nil, 0o644))
		r.plan.Names = c.names
		if c.env != "" {
			k, v, _ := strings.Cut(c.env, "=")
			t.Setenv(k, v)
		} else {
			t.Setenv("FAIL_DUMP", "")
			t.Setenv("EMPTY_DUMP", "")
		}
		err := Remove(r.plan, r.runner(""))
		_, plist := os.Stat(r.plan.PlistPath)
		if c.want == "" {
			if err != nil || plist == nil {
				t.Errorf("%s: %v, still there: %v", what, err, plist == nil)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) || plist != nil {
			t.Errorf("%s: %v, want %q; daemon there: %v", what, err, c.want, plist == nil)
		}
		if c.item != "" {
			if got, _ := r.get("ocluso.keychain-db", c.item); got != "only-copy" {
				t.Errorf("%s: %s is gone", what, c.item)
			}
		}
		os.Unsetenv("FAIL_DUMP")
		os.Unsetenv("EMPTY_DUMP")
	}
}

// ReadKeys gives every key there is, asked for or not.
func TestReadKeysGivesThemAll(t *testing.T) {
	r := newScriptRig(t)
	r.put("ocluso.keychain-db", "A", awkward)
	r.put("ocluso.keychain-db", "LOST", "x")
	r.plan.Names = []string{"A", "GONE"}
	keys, err := ReadKeys(r.plan, r.runner(""))
	if err != nil || len(keys) != 2 || keys["A"] != hex.EncodeToString([]byte(awkward)) || keys["LOST"] != "78" {
		t.Errorf("%v %v", keys, err)
	}
	t.Setenv("FAIL_DUMP", "1")
	if _, err := ReadKeys(r.plan, r.runner("")); err == nil {
		t.Error("a keychain that can't be listed was read as empty")
	}
}

// listScript only lists the names in the daemon's keychain, with the very
// function the root scripts use.
func listScript(t *testing.T, p InstallPlan) string {
	t.Helper()
	head, _, ok := strings.Cut(render(daemonReadTmpl, p), "\nLIST=$(stored)")
	if !ok || !strings.Contains(head, "stored() {") {
		t.Fatal("the root script no longer lists the keychain with stored()")
	}
	return head + "\nstored\n"
}

func TestStored(t *testing.T) {
	r := newScriptRig(t)
	list := func() string {
		t.Helper()
		var out, errb strings.Builder
		if err := r.runner("")(listScript(t, r.plan), nil, &out, &errb); err != nil {
			t.Fatalf("%v: %s", err, errb.String())
		}
		return out.String()
	}
	if got := list(); got != "" {
		t.Errorf("an empty keychain lists %q", got)
	}
	r.put("ocluso.keychain-db", "MADE_UP", "x")
	r.put("ocluso.keychain-db", "made.up-2", "x")
	r.put("ocluso.keychain-db", "sp ace", "x")
	if got := strings.Fields(list()); len(got) != 3 || !slices.Contains(got, "MADE_UP") || !slices.Contains(got, "made.up-2") || !slices.Contains(got, "-") {
		t.Errorf("listed %q", got)
	}
}

// The app asks for the keychain watch with keychain_watch: the install it
// runs as root then has it.
func TestSetupWithKeychainWatch(t *testing.T) {
	r := newScriptRig(t)
	r.plan.Policy = filepath.Join(r.dir, "broker.json")
	for _, want := range []bool{false, true} {
		var got string
		run := func(script string, stdin io.Reader, stdout, stderr io.Writer) error {
			if strings.Contains(script, "# ocluso broker: run the daemon as its own user") {
				got = script
			}
			return r.runner("")(script, stdin, stdout, stderr)
		}
		var out strings.Builder
		if err := Setup(r.plan, SetupRequest{V: 1, OwnerUID: 501, KeychainWatch: want}, &out, run); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, `launchctl bootstrap system "$WPLIST"`) != want {
			t.Errorf("keychain_watch %v, but the script says otherwise", want)
		}
	}
}
