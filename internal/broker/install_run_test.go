package broker

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The migrate and uninstall scripts, run for real against stand-ins: sudo
// (which counts password prompts), security (keychains as folders of files)
// and ocluso (handover and restore). It checks what a person sees: how often
// they are asked for their password, that every key arrives byte for byte,
// and that the daemon's keychain is only ever opened through sudo.

const fakeSudo = `#!/bin/sh
[ -n "$IN_SUDO" ] || echo prompt >> "$FAKE/prompts"
IN_SUDO=1; export IN_SUDO
while [ $# -gt 0 ]; do case $1 in -H) shift;; -u) shift 2;; *) break;; esac; done
exec "$@"
`

const fakeSecurity = `#!/bin/sh
kc() { case "$1" in "") echo "$FAKE/kc/login";; *) echo "$FAKE/kc/$(basename "$1")";; esac; }
guard() {
  case "$1" in
    "$FAKE/kc/login") [ -z "$IN_SUDO" ] || echo "login keychain opened through sudo" >> "$FAKE/errors";;
    *) [ -n "$IN_SUDO" ] || echo "daemon keychain opened without sudo" >> "$FAKE/errors";;
  esac
}
case "$1" in
  -i)
    while IFS= read -r line; do
      eval "set -- $line"
      case $1 in
        unlock-keychain) [ "$3" = "$(cat "$FAKE/pw")" ] || echo "wrong keychain password" >> "$FAKE/errors";;
        add-generic-password)
          shift; a=; x=; k=
          while [ $# -gt 0 ]; do case $1 in -U) shift;; -s|-l) shift 2;; -a) a=$2; shift 2;; -X) x=$2; shift 2;; *) k=$1; shift;; esac; done
          d=$(kc "$k"); guard "$d"; mkdir -p "$d"; printf %s "$x" | xxd -r -p > "$d/$a";;
      esac
    done;;
  find-generic-password)
    shift; w=0; a=; k=
    while [ $# -gt 0 ]; do case $1 in -w) w=1; shift;; -s) shift 2;; -a) a=$2; shift 2;; *) k=$1; shift;; esac; done
    d=$(kc "$k"); guard "$d"
    # The login keychain's values may be encrypted: only ocluso reads them.
    [ $w = 0 ] || [ "$d" != "$FAKE/kc/login" ] || echo "a login keychain value read with security" >> "$FAKE/errors"
    if [ -z "$a" ]; then [ -n "$(ls "$d" 2>/dev/null)" ] || exit 44; exit 0; fi # any item at all
    [ -f "$d/$a" ] || exit 44
    if [ $w = 1 ]; then cat "$d/$a"; echo; fi;;
  delete-generic-password)
    shift; a=; k=
    while [ $# -gt 0 ]; do case $1 in -s) shift 2;; -a) a=$2; shift 2;; *) k=$1; shift;; esac; done
    d=$(kc "$k"); guard "$d"; rm -f "$d/$a";;
  dump-keychain) # attributes only, as macOS prints them
    d=$(kc "$2"); guard "$d"
    [ -z "$FAIL_DUMP" ] || exit 1
    [ -z "$EMPTY_DUMP" ] || exit 0
    ls "$d" 2>/dev/null | while IFS= read -r n; do
      printf 'keychain: "%s"\nversion: 512\nclass: "genp"\nattributes:\n    0x00000007 <blob>="ocluso: %s"\n' "$2" "$n"
      printf '    "acct"<blob>="%s"\n    "cdat"<timedate>=0x00  "20261221Z"\n    "svce"<blob>="ocluso"\n' "$n"
    done;;
  delete-keychain) d=$(kc "$2"); guard "$d"; rm -rf "$d";;
esac
`

const fakeOcluso = `#!/bin/sh
case "$2" in
  export)
    [ "$3" = --lines ] || exit 64; shift 3
    for n in "$@"; do
      if [ -f "$FAKE/kc/login/$n" ]; then printf '%s %s\n' "$n" "$(xxd -p < "$FAKE/kc/login/$n" | tr -d '\n')"; else echo "skipped $n (not in your login keychain)" >&2; fi
    done;;
  handover) [ -f "$FAKE/kc/ocluso.keychain-db/$3" ] || exit 1; rm -f "$FAKE/kc/login/$3";;
  restore) [ "$FAIL_RESTORE" != "$3" ] || exit 1; mkdir -p "$FAKE/kc/login"; cat > "$FAKE/kc/login/$3";;
esac
`

type scriptRig struct {
	t    *testing.T
	dir  string
	plan InstallPlan
}

func newScriptRig(t *testing.T) *scriptRig {
	if runtime.GOOS == "windows" {
		t.Skip("sh scripts")
	}
	for _, tool := range []string{"sh", "xxd", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	if os.Getuid() == 0 {
		t.Skip("the scripts refuse to run as root")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	must(t, os.MkdirAll(bin, 0o755))
	for name, body := range map[string]string{"sudo": fakeSudo, "security": fakeSecurity, "ocluso": fakeOcluso, "launchctl": "#!/bin/sh\n"} {
		must(t, os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755))
	}
	p := DefaultPlan("_ocluso", 501, filepath.Join(bin, "ocluso"))
	p.Security = filepath.Join(bin, "security")
	p.Keychain = filepath.Join(dir, "daemon", "ocluso.keychain-db")
	p.PasswordFile = filepath.Join(dir, "pw")
	p.PlistPath = filepath.Join(dir, "broker.plist")
	p.Exe = filepath.Join(dir, "exe")
	p.StateDir = filepath.Join(dir, "state")
	p.Socket = filepath.Join(dir, "run", "broker.sock")
	p.WatchPlist = filepath.Join(dir, "watch.plist")
	p.WatchExe = filepath.Join(dir, "watch-exe")
	p.WatchDir = filepath.Join(dir, "watch")
	must(t, os.WriteFile(p.PasswordFile, []byte("kcpw\n"), 0o600))
	must(t, os.MkdirAll(filepath.Dir(p.Keychain), 0o755))
	must(t, os.WriteFile(p.Keychain, nil, 0o600)) // the scripts look whether it is there; its items are in kc
	return &scriptRig{t: t, dir: dir, plan: p}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (r *scriptRig) put(keychain, name, value string) {
	d := filepath.Join(r.dir, "kc", keychain)
	must(r.t, os.MkdirAll(d, 0o755))
	must(r.t, os.WriteFile(filepath.Join(d, name), []byte(value), 0o600))
}

func (r *scriptRig) get(keychain, name string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(r.dir, "kc", keychain, name))
	return string(b), err == nil
}

// run runs script and returns its output, whether it succeeded and how
// often sudo would have asked for the password.
func (r *scriptRig) run(script string, env ...string) (string, bool, int) {
	os.Remove(filepath.Join(r.dir, "prompts"))
	cmd := exec.Command("sh")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append([]string{"FAKE=" + r.dir, "PATH=" + filepath.Join(r.dir, "bin") + ":" + os.Getenv("PATH"), "HOME=" + r.dir}, env...)
	out, err := cmd.CombinedOutput()
	prompts, _ := os.ReadFile(filepath.Join(r.dir, "prompts"))
	if errs, _ := os.ReadFile(filepath.Join(r.dir, "errors")); len(errs) > 0 {
		r.t.Errorf("%s", errs)
	}
	return string(out), err == nil, strings.Count(string(prompts), "prompt")
}

const awkward = "a b'c\"%s\\n$x(y)&;|`d`"

func TestMigrateAsksOnce(t *testing.T) {
	r := newScriptRig(t)
	r.put("login", "A", awkward)
	r.put("login", "B", "plain-123")
	r.plan.Names = []string{"A", "B"}
	must(t, r.plan.Validate())
	out, ok, prompts := r.run(r.plan.MigrateScript())
	if !ok || prompts != 1 {
		t.Fatalf("ok=%v, %d password prompts, want 1:\n%s", ok, prompts, out)
	}
	for name, want := range map[string]string{"A": awkward, "B": "plain-123"} {
		if got, _ := r.get("ocluso.keychain-db", name); got != want {
			t.Errorf("%s in the daemon's keychain is %q, want %q", name, got, want)
		}
		if _, left := r.get("login", name); left {
			t.Errorf("%s is still in the login keychain", name)
		}
	}
}

func TestMigrateLeavesAFailedKey(t *testing.T) {
	r := newScriptRig(t)
	r.put("login", "A", "one")
	r.plan.Names = []string{"MISSING", "A"}
	out, ok, prompts := r.run(r.plan.MigrateScript())
	if ok || prompts != 1 || !strings.Contains(out, "FAILED MISSING") || !strings.Contains(out, "moved A") {
		t.Fatalf("ok=%v prompts=%d:\n%s", ok, prompts, out)
	}
}

func TestUninstallAsksTwiceAndBringsKeysBack(t *testing.T) {
	r := newScriptRig(t)
	r.put("ocluso.keychain-db", "A", awkward)
	r.put("ocluso.keychain-db", "B", "plain-123")
	must(t, os.WriteFile(r.plan.PlistPath, nil, 0o644))
	// A keychain watch beside it goes with it; what it found stays.
	must(t, os.MkdirAll(r.plan.WatchDir, 0o755))
	for _, f := range []string{r.plan.WatchPlist, r.plan.WatchExe, filepath.Join(r.plan.WatchDir, "status.json"), filepath.Join(r.plan.WatchDir, "keychain-reads.jsonl")} {
		must(t, os.WriteFile(f, nil, 0o644))
	}
	r.plan.Names = []string{"A", "B"}
	out, ok, prompts := r.run(r.plan.UninstallScript())
	if !ok || prompts != 2 {
		t.Fatalf("ok=%v, %d password prompts, want 2:\n%s", ok, prompts, out)
	}
	for name, want := range map[string]string{"A": awkward, "B": "plain-123"} {
		if got, _ := r.get("login", name); got != want {
			t.Errorf("%s came back as %q, want %q", name, got, want)
		}
	}
	if _, err := os.Stat(filepath.Join(r.dir, "kc", "ocluso.keychain-db")); err == nil {
		t.Error("the daemon's keychain is still there")
	}
	for _, f := range []string{r.plan.PlistPath, r.plan.PasswordFile, r.plan.WatchPlist, r.plan.WatchExe, filepath.Join(r.plan.WatchDir, "status.json")} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s is still there", f)
		}
	}
	if _, err := os.Stat(filepath.Join(r.plan.WatchDir, "keychain-reads.jsonl")); err != nil {
		t.Error("what the watch found went too")
	}
}

func TestUninstallRemovesNothingIfAKeyFails(t *testing.T) {
	r := newScriptRig(t)
	r.put("ocluso.keychain-db", "A", "one")
	r.put("ocluso.keychain-db", "B", "two")
	must(t, os.WriteFile(r.plan.PlistPath, nil, 0o644))
	r.plan.Names = []string{"A", "B"}
	out, ok, prompts := r.run(r.plan.UninstallScript(), "FAIL_RESTORE=B")
	if ok || prompts != 1 || !strings.Contains(out, "Nothing was removed") {
		t.Fatalf("ok=%v prompts=%d:\n%s", ok, prompts, out)
	}
	if _, there := r.get("ocluso.keychain-db", "B"); !there {
		t.Error("B was lost")
	}
	if _, err := os.Stat(r.plan.PlistPath); err != nil {
		t.Error("the daemon was removed although a key failed")
	}
}

// A key in the daemon's keychain that ocluso has no record of comes back too,
// and nothing is removed while one is left.
func TestUninstallBringsBackKeysNobodyNamed(t *testing.T) {
	for _, names := range [][]string{nil, {"A"}} { // tokens.json lost, or older than the Vault
		r := newScriptRig(t)
		r.put("ocluso.keychain-db", "A", awkward)
		r.put("ocluso.keychain-db", "LOST", "only-copy")
		must(t, os.WriteFile(r.plan.PlistPath, nil, 0o644))
		r.plan.Names = names
		out, ok, prompts := r.run(r.plan.UninstallScript())
		if !ok || prompts != 2 {
			t.Fatalf("%v: ok=%v prompts=%d:\n%s", names, ok, prompts, out)
		}
		for n, want := range map[string]string{"A": awkward, "LOST": "only-copy"} {
			if got, _ := r.get("login", n); got != want {
				t.Errorf("%v: %s came back as %q", names, n, got)
			}
		}
		r = newScriptRig(t)
		r.put("ocluso.keychain-db", "LOST", "only-copy")
		must(t, os.WriteFile(r.plan.PlistPath, nil, 0o644))
		out, ok, _ = r.run(r.plan.UninstallScript(), "FAIL_RESTORE=LOST")
		if _, there := r.get("ocluso.keychain-db", "LOST"); ok || !there || !strings.Contains(out, "FAILED LOST") {
			t.Errorf("LOST: ok=%v there=%v\n%s", ok, there, out)
		}
	}
	// A key ocluso has as moved, without a value there: named, and nothing is removed.
	r := newScriptRig(t)
	r.put("ocluso.keychain-db", "A", "one")
	must(t, os.WriteFile(r.plan.PlistPath, nil, 0o644))
	r.plan.Names = []string{"A", "GONE"}
	out, ok, _ := r.run(r.plan.UninstallScript())
	if _, err := os.Stat(r.plan.PlistPath); ok || err != nil || !strings.Contains(out, "FAILED GONE: the daemon's keychain has no value for it") {
		t.Errorf("GONE: ok=%v %v\n%s", ok, err, out)
	}
	if out, ok, _ := r.run(r.plan.UninstallScript(), "WITHOUT=GONE"); !ok { // the person's own choice
		t.Errorf("WITHOUT=GONE: %s", out)
	}
	if _, err := os.Stat(r.plan.PlistPath); err == nil {
		t.Error("WITHOUT=GONE: the daemon is still there")
	}
}
