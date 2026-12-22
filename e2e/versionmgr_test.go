package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Version managers put their own `terraform` on PATH and pick the version per
// folder. These stand-ins behave like tfenv, asdf and mise in the ways that
// matter to a shim: where they sit on PATH, and how they find the real program.

// fakeTerraform prints its version and the first 8 hex digits of the key it got.
func fakeTerraform(version string) string {
	return `#!/bin/sh
k=none
if [ -n "${GITHUB_TOKEN:-}" ]; then k=$( (printf '%s' "$GITHUB_TOKEN" | sha256sum 2>/dev/null || printf '%s' "$GITHUB_TOKEN" | shasum -a 256) | cut -c1-8); fi
echo "Terraform v` + version + ` key=$k"
`
}

// tfenv: ~/.tfenv/bin/terraform reads .terraform-version and runs that version directly.
const tfenvShim = `#!/bin/sh
v=$(cat .terraform-version 2>/dev/null || echo 1.5.0)
exec "$VM_ROOT/versions/$v/terraform" "$@"
`

// asdf: ~/.asdf/shims/terraform reads .tool-versions. "system" means the next
// terraform on PATH after asdf's own shims, which is how asdf, mise and pyenv
// fall back to the one installed outside them.
const asdfShim = `#!/bin/sh
v=$(awk '$1=="terraform"{print $2}' .tool-versions 2>/dev/null)
if [ "$v" = system ]; then
  here=$(cd "$(dirname "$0")" && pwd -P)
  IFS=:
  for d in $PATH; do
    [ "$(cd "$d" 2>/dev/null && pwd -P)" = "$here" ] && continue
    if [ -x "$d/terraform" ]; then unset IFS; exec "$d/terraform" "$@"; fi
  done
  echo "asdf: no system terraform" >&2; exit 127
fi
exec "$VM_ROOT/versions/${v:-1.5.0}/terraform" "$@"
`

func TestVersionManagers(t *testing.T) {
	s := newSandbox(t)
	pat := randomToken("ghp_", 36)
	_, errb, code := s.tw(pat, nil, "add", "GITHUB_TOKEN", "--for", "terraform")
	must(t, code == 0, "add: %s", errb)

	vm := filepath.Join(s.root, "vm")
	for _, v := range []string{"1.5.0", "1.9.0"} {
		os.MkdirAll(filepath.Join(vm, "versions", v), 0o755)
		os.WriteFile(filepath.Join(vm, "versions", v, "terraform"), []byte(fakeTerraform(v)), 0o755)
	}
	tfenv, asdf, system, mise := filepath.Join(vm, "tfenv", "bin"), filepath.Join(vm, "asdf", "shims"), filepath.Join(vm, "system"), filepath.Join(vm, "mise", "installs", "terraform", "1.9.0", "bin")
	for _, d := range []string{tfenv, asdf, system, mise} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(tfenv, "terraform"), []byte(tfenvShim), 0o755)
	os.WriteFile(filepath.Join(asdf, "terraform"), []byte(asdfShim), 0o755)
	os.WriteFile(filepath.Join(system, "terraform"), []byte(fakeTerraform("1.3.0")), 0o755)
	os.WriteFile(filepath.Join(mise, "terraform"), []byte(fakeTerraform("1.9.0")), 0o755)

	shimDir := filepath.Join(s.home, ".config", "ocluso", "shims")
	repo := filepath.Join(s.root, "repo")
	os.MkdirAll(repo, 0o755)

	// run starts terraform the way a terminal would, with this PATH, and gives up
	// after 20 seconds: a shim and a version manager that keep calling each other never end.
	run := func(path []string, extra ...string) (string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		args := append([]string{"version"}, extra...)
		name := "terraform"
		if len(extra) > 0 && extra[0] == "--ocluso-run" {
			name, args = twBin, []string{"run", "-t", "GITHUB_TOKEN", "--", "terraform", "version"}
		}
		env := append(s.env("VM_ROOT="+vm, "SHLVL=1"), "PATH="+strings.Join(append(path, "/usr/bin", "/bin"), ":"))
		// Three machines in one: a terraform in a new place would be asked about.
		os.Remove(filepath.Join(s.home, ".config", "ocluso", "programs.json"))
		if name == "terraform" {
			// What the shell would find first: exec.Command looks in our PATH, not the child's.
			for _, d := range path {
				if fi, err := os.Stat(filepath.Join(d, "terraform")); err == nil && fi.Mode()&0o111 != 0 {
					name = filepath.Join(d, "terraform")
					break
				}
			}
		}
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir, cmd.Env = repo, env
		out, err := cmd.CombinedOutput()
		must(t, ctx.Err() == nil, "PATH %v: still running after 20 seconds, so the shim and the version manager call each other: %s", path, out)
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return s.record(string(out)), code
	}
	want := func(out, version, key string) {
		t.Helper()
		must(t, strings.Contains(out, "Terraform v"+version+" key="+key), "want v%s with key %s, got: %s", version, key, out)
	}

	// tfenv after Ocluso's folder: the key arrives, and tfenv still picks the folder's version.
	os.WriteFile(filepath.Join(repo, ".terraform-version"), []byte("1.9.0\n"), 0o644)
	out, code := run([]string{shimDir, tfenv})
	must(t, code == 0, "tfenv: %s", out)
	want(out, "1.9.0", h8(pat))

	// asdf after Ocluso's folder, with a version of its own.
	os.WriteFile(filepath.Join(repo, ".tool-versions"), []byte("terraform 1.5.0\n"), 0o644)
	out, code = run([]string{shimDir, asdf, system})
	must(t, code == 0, "asdf: %s", out)
	want(out, "1.5.0", h8(pat))

	// asdf with "system": it looks on PATH past its own folder and finds Ocluso's
	// shim again. The shim must not hand it back to asdf for ever.
	os.WriteFile(filepath.Join(repo, ".tool-versions"), []byte("terraform system\n"), 0o644)
	out, code = run([]string{shimDir, asdf, system})
	must(t, code == 0, "asdf system: %s", out)
	want(out, "1.3.0", h8(pat))

	// The same with Ocluso's folder after asdf's: asdf goes first and lands on Ocluso's shim.
	out, code = run([]string{asdf, shimDir, system})
	must(t, code == 0, "asdf first, system: %s", out)
	want(out, "1.3.0", h8(pat))

	// mise activate puts the version's own folder first: the shim is skipped. It
	// still works, without the key, and doctor says why.
	out, code = run([]string{mise, shimDir})
	must(t, code == 0, "mise first: %s", out)
	want(out, "1.9.0", "none")
	doc, _, _ := s.run(repo, "", append(s.env("SHLVL=1"), "PATH="+strings.Join([]string{mise, shimDir, filepath.Join(s.home, ".local", "bin"), "/usr/bin", "/bin"}, ":")), twBin, "doctor")
	must(t, strings.Contains(doc, "get no keys") && strings.Contains(doc, "mise/installs/terraform/1.9.0/bin/terraform"),
		"doctor should say terraform runs mise's copy instead of going through Ocluso: %s", doc)

	// Without shims at all: ocluso run gives the key to whichever terraform comes first.
	out, code = run([]string{mise, shimDir}, "--ocluso-run")
	must(t, code == 0, "ocluso run: %s", out)
	want(out, "1.9.0", h8(pat))

	// A command that runs itself, like make running make, is no loop: the inner one
	// still finds the only recur there is, and still has the key.
	_, errb, code = s.tw("", nil, "edit", "GITHUB_TOKEN", "--for", "terraform,recur")
	must(t, code == 0, "edit: %s", errb)
	os.WriteFile(filepath.Join(system, "recur"), []byte(`#!/bin/sh
if [ -z "${INNER:-}" ]; then INNER=1 exec recur; fi
`+strings.SplitN(fakeTerraform("inner"), "\n", 2)[1]), 0o755)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(shimDir, "recur"))
	cmd.Dir, cmd.Env = repo, append(s.env(), "PATH="+strings.Join([]string{shimDir, system, "/usr/bin", "/bin"}, ":"))
	b, _ := cmd.CombinedOutput()
	must(t, ctx.Err() == nil, "recur never ended: %s", b)
	want(s.record(string(b)), "inner", h8(pat))

	s.assertNoLeak(pat)
}
