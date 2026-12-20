package broker

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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
		cmd.Env = []string{"FAKE=" + r.dir, "PATH=" + filepath.Join(r.dir, "bin") + ":" + os.Getenv("PATH"), "HOME=" + r.dir, "IN_SUDO=1"}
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
