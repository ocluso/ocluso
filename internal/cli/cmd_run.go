package cli

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ocluso/ocluso/internal/agent"
	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/awsprofile"
	"github.com/ocluso/ocluso/internal/clip"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/hostlog"
	"github.com/ocluso/ocluso/internal/policy"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/runner"
	"github.com/ocluso/ocluso/internal/store"
)

// selfPath is the path written into shims, hooks and app settings.
func selfPath() (string, error) {
	if p := testBin(); p != "" {
		return p, nil
	}
	return ownPath()
}

// ownPath goes by the running program only. Variables and PATH can come from a
// repository (direnv, a project's agent settings), which must never decide
// what every later `gh` starts.
func ownPath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if s := stablePath(p); s != p {
		return s, nil
	}
	// A link in a usual folder outlives the versioned file it points at.
	for _, d := range []string{filepath.Join(config.Home(), ".local", "bin"), filepath.Join(config.Home(), "bin"), "/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin", "/usr/bin"} {
		l := filepath.Join(d, "ocluso")
		if r, err := filepath.EvalSymlinks(l); err == nil && r == p {
			return l, nil
		}
	}
	return p, nil
}

// stablePath turns Homebrew's versioned path, which an upgrade deletes, into
// the one that stays: …/Cellar/ocluso/0.1.0/bin/ocluso -> …/bin/ocluso.
func stablePath(p string) string {
	prefix, rest, ok := strings.Cut(p, "/Cellar/")
	if !ok {
		return p
	}
	link := filepath.Join(prefix, "bin", filepath.Base(rest))
	if r, err := filepath.EvalSymlinks(link); err == nil && r == p {
		return link
	}
	return p
}

func (a *App) cmdRun(in []string) (int, error) {
	p, err := parse(in, []spec{{"token", "t", kMulti}, {"env", "e", kMulti}, {"no-mask", "", kBool}, {"pty", "", kString}, {"no-project", "", kBool}, {"env-file", "", kString}, {"stand-in", "", kOpt}, {"clean-env", "", kBool}, {"outgoing", "", kString}, {"file", "", kString}}, true)
	if err != nil {
		return exitUsage, err
	}
	argv := p.after
	if len(p.pos) > 0 {
		argv = append(p.pos, argv...)
	}
	if len(argv) == 0 {
		return exitUsage, usagef("usage: ocluso run [-t NAME]... -- COMMAND [ARGS...]")
	}
	if p.has("no-mask") {
		if err := a.loosen("--no-mask"); err != nil {
			return exitErr, err
		}
		if !a.stdinTTY() {
			return exitErr, errors.New("--no-mask is only allowed in an interactive terminal")
		}
		if pol, _ := policy.Current(); pol.ForbidNoMask {
			return exitErr, errors.New("--no-mask is not allowed" + pol.Ask())
		}
	}
	if err := a.outgoingOption(p.str("outgoing")); err != nil {
		return exitUsage, err
	}
	if p.has("no-project") && p.has("env-file") {
		return exitUsage, usagef("--no-project ignores every env file, so it can't be combined with --env-file")
	}
	if p.has("file") {
		if p.has("no-mask") {
			return exitUsage, usagef("--file can't be combined with --no-mask")
		}
		if _, _, err := checkFileArgs(p.multi("file"), argv); err != nil {
			return exitUsage, err
		}
	}
	if p.has("stand-in") && filepath.Base(argv[0]) == "claude" { // what guard-ai did
		if err := otherClaudeRoute(argv); err != nil {
			return exitErr, fmt.Errorf("not run: %w", err)
		}
	}
	f, err := a.load()
	if err != nil {
		return exitErr, err
	}
	a.askFor, a.starts = strings.Join(argv, " "), programAt(argv[0])
	a.use.program, a.use.via = argv[0], "run"
	a.ruleCmd = argv
	if err := a.decoyArgs(argv, "run"); err != nil {
		return exitErr, err
	}
	if err := a.kubeGate(f, argv); err != nil {
		return exitErr, err
	}
	names := p.multi("token")
	aliases := map[string]string{}
	// -e VAR=SECRET: inject SECRET as $VAR for this run only.
	for _, m := range p.multi("env") {
		v, tok, ok := strings.Cut(m, "=")
		if !ok || !store.ValidEnvName(v) || tok == "" {
			return exitUsage, usagef("-e expects ENV_VAR=SECRET, e.g. -e GH_TOKEN=github-work (got %q)", m)
		}
		aliases[v] = tok
		names = append(names, tok)
	}
	explicit := len(names) > 0
	var env envGate // references in .env files; only approved ones are in env.refs
	// With --clean-env, -t and -e are the whole list unless a file is named too.
	if !p.has("no-project") && !(p.has("clean-env") && explicit && !p.has("env-file")) {
		if env, err = a.lookupEnv(".", p.multi("env-file")); err != nil {
			if !explicit || p.has("env-file") {
				return exitErr, fmt.Errorf("not run: %w\n  Fix that, or leave env files out with --no-project", err)
			}
			a.eprintf("ocluso: warning: %v (file ignored)\n", err)
			env = envGate{}
		}
		a.denyEnv(env, "run", strings.Join(argv, " "))
		if !env.named && len(env.refs) > 0 {
			var both []string
			for _, v := range refVars(env) {
				if m := modeVars(filepath.Dir(env.from[v]))[v]; m != "" {
					both = append(both, v+" ("+m+")")
				}
			}
			if len(both) > 0 {
				a.eprintf("ocluso: note: this run uses the key in .env for %s, not the other file's\n", strings.Join(both, ", "))
			}
		}
		for _, n := range env.ignored {
			a.eprintf("ocluso: warning: %s\n", n)
		}
		a.addLinks(f, &env, "", argv, "run", strings.Join(argv, " "))
	}
	var sel selection
	var trusted *project.Project
	if explicit {
		sel = applyUses(f, ".", filepath.Base(argv[0]), names, aliases, true, false)
		names, aliases = sel.names, sel.aliases
	} else {
		var gate projectGate
		if !p.has("no-project") {
			if gate, err = a.lookupProject("."); err != nil {
				return exitErr, err
			}
		}
		if ok, asked := a.trustNow(gate, filepath.Base(argv[0])); ok {
			if gate, err = a.lookupProject("."); err != nil {
				return exitErr, err
			}
			if nf, err := a.load(); err == nil {
				f = nf
			}
		} else {
			gate.asked = asked
		}
		// Only a declaration the user approved on this machine is honoured.
		proj := gate.trusted()
		trusted = proj
		if msg := gate.openMsg(); msg != "" {
			return exitErr, errors.New("not run: " + msg)
		}
		sel = runKeys(f, proj, ".", argv[0], argv[1:])
		names, aliases = sel.names, sel.aliases
		if gate.blocked() {
			a.denyProject(gate, "run", strings.Join(argv, " "), "")
		}
		if len(names)+len(env.refs)+len(env.open) == 0 && !p.has("file") && (gate.blocked() || len(env.blocked) > 0) {
			return exitErr, exitError{exitErr, "ocluso: nothing to inject, so the command was not run (pass -t NAME to choose tokens yourself)"}
		}
		if len(names)+len(env.refs)+len(env.open) == 0 && !p.has("file") {
			return exitUsage, usagef("no tokens selected: pass -t NAME, bind tokens to %s (ocluso edit NAME --for %s), declare them in %s, or refer to them in .env (ocluso convert --dry-run)",
				filepath.Base(argv[0]), filepath.Base(argv[0]), project.FileName)
		}
	}
	a.lendFiles = true
	if !explicit { // with -t, the person or agent named the key and the program themselves
		if err := a.programGate(argv[0], keysFor(f, names, env.refs)); err != nil {
			return exitErr, fmt.Errorf("not run: %w", err)
		}
	}
	r, err := a.resolveTokens(f, names, aliases, true, filepath.Base(argv[0]))
	if r != nil {
		defer r.keys.close()
		if !explicit {
			r.unnamed(f, trusted, aliases, filepath.Base(argv[0]))
		}
	}
	if err == nil && len(r.files) > 0 && p.has("no-mask") {
		err = errors.New("not run: ocluso has to stay to delete the key file, so it can't be combined with --no-mask")
	}
	if err == nil && !p.has("file") {
		argv, err = fillPath(argv, r)
	}
	if err == nil {
		err = sel.enforce(r)
	}
	if err == nil {
		err = a.addEnvRefs(f, r, env, explicit, false, filepath.Base(argv[0]))
	}
	if err != nil {
		return exitErr, err
	}
	files, err := a.fillFiles(f, p.multi("file"), argv)
	if err != nil {
		return exitErr, err
	}
	only := strings.FieldsFunc(strings.Join(p.multi("stand-in"), ","), func(c rune) bool { return c == ',' })
	for _, n := range only {
		if !contains(r.used(), n) {
			return exitErr, fmt.Errorf("--stand-in names %s, which this command does not get; add -t %s", printable(n), printable(n))
		}
	}
	done, err := a.useStandIns(f, r, argv, p.str("outgoing"), func(n string) bool { return p.has("stand-in") && (len(only) == 0 || contains(only, n)) })
	if err != nil {
		return exitErr, fmt.Errorf("not run: %w", err)
	}
	defer done()
	if r.standIn && p.has("no-mask") {
		return exitErr, errors.New("not run: a stand-in needs ocluso to stay in between, so it can't be combined with --no-mask")
	}
	if err := files.keepStandIns(r, p.has("stand-in") && len(only) == 0); err != nil {
		return exitErr, fmt.Errorf("not run: %w", err)
	}
	fromFiles := append(given(r, env.links), files.names...)
	if err := a.dataGate(argv, fromFiles); err != nil {
		return exitErr, err
	}
	r.add(files.names, files.secrets)
	for v, path := range files.env {
		r.env[v] = path
	}
	argv = files.argv
	a.markApproved(f, r)
	used := r.used()
	pty := p.str("pty")
	if pty == "" {
		pty = "auto"
	}
	id, start := audit.NewID(), time.Now()
	a.useID = id
	res := ""
	if p.has("no-mask") {
		res = "unmasked (interactive)"
	} else if r.standIn {
		res = "stand-in: " + r.env[standInEnv]
	}
	res = a.notePinned(res)
	a.audit(audit.Entry{ID: id, Event: "access", Via: "run", Tokens: used, Command: strings.Join(argv, " "), Result: res}, r.secrets...)
	var hidden atomic.Int64
	var base []string
	if p.has("clean-env") {
		base = cleanEnv(os.Environ())
	}
	r.keys.running()
	penv, stopRec := a.recorder(f, used, base)
	for k, v := range penv {
		r.env[k] = v
	}
	code, err := runner.Run(argv, runner.Options{Hidden: &hidden, Base: base, Env: r.env, Secrets: r.secrets, Mask: !p.has("no-mask"),
		PTY: pty, ExcludePathDir: config.ShimDir(), Path: firstNonEmpty(a.pin, a.program), Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stderr, Pipes: files.pipes, Tap: a.decoyTap("run", argv)})
	if err == nil {
		files.explain(a, code)
	}
	a.audit(audit.Entry{ID: id, Event: "end", Via: "run", Tokens: used, Command: strings.Join(argv, " "),
		Result: fmt.Sprintf("exit %d", code), DurationMS: time.Since(start).Milliseconds(), Hidden: hidden.Load(), Hosts: stopRec()}, r.secrets...)
	return code, err
}

// given returns the tokens of names that r really holds.
func given(r *resolved, names []string) (out []string) {
	for _, n := range names {
		if contains(r.names, n) && !contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// cleanEnv keeps what programs need to run at all, and nothing that could be a
// credential. The agent markers stay, or an agent could hide behind it.
func cleanEnv(environ []string) []string {
	keep := map[string]bool{}
	for _, n := range strings.Fields(`HOME USER LOGNAME SHELL PATH PWD TMPDIR TERM COLORTERM NO_COLOR COLUMNS LINES LANG TZ CI
		XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS
		SSL_CERT_FILE SSL_CERT_DIR NODE_EXTRA_CA_CERTS REQUESTS_CA_BUNDLE CURL_CA_BUNDLE
		HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
		OCLUSO_HOME OCLUSO_KEYRING OCLUSO_SERVICE OCLUSO_NO_SYSLOG OCLUSO_APPROVE_BY OCLUSO_TEST_KEYRING_DIR OCLUSO_TEST_IGNORE_PARENTS`) {
		keep[n] = true
	}
	for _, m := range agent.Markers {
		keep[m.Env] = true
	}
	out := []string{}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasSuffix(strings.ToLower(k), "_proxy") && strings.Contains(v, "@") {
			continue // a proxy address with a password in it
		}
		if keep[k] || strings.HasPrefix(k, "LC_") {
			out = append(out, kv)
		}
	}
	return out
}

// shimKeys decides which keys a linked command gets in dir. proj is the
// folder's approved declaration, or nil. `ocluso which` asks it too.
func shimKeys(f *store.File, proj *project.Project, dir, cmd string, args []string) selection {
	names, aliases := implicitTokens(f, proj, cmd, args)
	return applyUses(f, dir, filepath.Base(cmd), names, aliases, false, false)
}

// notePinned adds to a use's result that the key holder gave a key itself. The
// holder's own entry says which key and tool; this one also reaches a log receiver.
func (a *App) notePinned(res string) string {
	if a.pin == "" {
		return res
	}
	return strings.TrimPrefix(res+"; ", "; ") + "the key itself, from the key holder"
}

// programAt is the full path of the program that will be started for a name, as
// the runner finds it, or "" if there is none.
func programAt(name string) string {
	p, err := runner.LookPath(name, config.ShimDir())
	if err != nil {
		return ""
	}
	if p, err = filepath.Abs(p); err != nil {
		return ""
	}
	if fi, err := os.Stat(p); err != nil || fi.IsDir() {
		return ""
	}
	return p
}

// runKeys is shimKeys for `ocluso run -- cmd` without -t or -e.
func runKeys(f *store.File, proj *project.Project, dir, cmd string, args []string) selection {
	names, aliases := implicitTokens(f, proj, cmd, args)
	if proj != nil && !proj.AppliesTo(filepath.Base(cmd)) {
		// explicit `run` in a project injects everything it declares
		names = append(names, proj.TokenNames()...)
		aliases = proj.Env
	}
	return applyUses(f, dir, filepath.Base(cmd), names, aliases, false, true)
}

// cmdShimExec is invoked by a shim: inject bound/project tokens, or exec
// directly. Without a key that it could not get, the command does not start
// (shimstop.go).
func (a *App) cmdShimExec(in []string) (int, error) {
	if len(in) == 0 {
		return exitUsage, usagef("shim-exec needs a command")
	}
	cmd := in[0]
	if strings.Contains(cmd, "/") { // shims pass a bare name; a path could be any program called "gh"
		return exitUsage, usagef("shim-exec takes a command name, not a path")
	}
	a.askFor = strings.Join(in, " ")
	a.use.program, a.use.via = cmd, "shim"
	a.ruleCmd = in
	if err := a.decoyArgs(in, "shim"); err != nil {
		return exitErr, err
	}
	if a.Agent { // first, so that no variable skips it
		f, err := a.load()
		if err == nil {
			err = a.kubeGate(f, in)
		}
		if err != nil {
			return exitErr, err
		}
	}
	// A version manager set to "system" looks past its own folder for the command
	// and can find this shim again, which would send it back to the version manager.
	if next, again := shimAgain(cmd); again {
		in = append([]string{next}, in[1:]...) // the keys are in the environment already
		return runner.Run(in, runner.Options{PTY: "auto", Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stderr})
	}
	if os.Getenv(awsprofile.NoInjectEnv) != "" {
		return runner.Run(in, runner.Options{ExcludePathDir: config.ShimDir(), PTY: "auto", Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stderr})
	}
	a.starts = programAt(cmd)
	f, err := a.load()
	if err != nil {
		a.eprintf("ocluso: warning: %v\n", err)
		f = nil
	}
	var names []string
	var trusted *project.Project
	var sel selection
	aliases := map[string]string{}
	// The keys of a folder are for what works in it: npm --prefix other, or
	// docker compose -f other/compose.yml, gets the other folder's or none.
	at, unsure := workDir(filepath.Base(cmd), in[1:])
	if unsure != "" { // keys kept to some folders are only for where it is plain
		a.scopeUnsure = unsure
	} else if at != physical(".") {
		a.scopeAt = at
	}
	if f != nil {
		gate, perr := projectGate{}, error(nil)
		if unsure == "" {
			gate, perr = a.lookupProject(at)
		}
		if perr != nil {
			a.eprintf("ocluso: warning: %v\n", perr)
		}
		if gate.blocked() && gate.proj.AppliesTo(filepath.Base(cmd)) {
			if ok, asked := a.trustNow(gate, filepath.Base(cmd)); ok {
				if g, err := a.lookupProject(at); err == nil {
					gate = g
				}
				if nf, err := a.load(); err == nil {
					f = nf
				}
			} else {
				gate.asked = asked
			}
		}
		// Tokens the user bound to this command are always injected; what the
		// repository's file asks for is injected only once the user trusts it.
		proj := gate.trusted()
		if base := filepath.Base(cmd); contains(f.Settings.ExtraShims, base) && proj != nil {
			if installs(base, in[1:]) {
				// Dependencies' install scripts don't get the project's keys, not
				// even if its file lists npm: that is meant for its own scripts.
				if contains(proj.Commands, base) && len(proj.Tokens) > 0 {
					a.eprintf("ocluso: installing runs other people's code, so this project's keys were not given to it. If the registry needs one: ocluso run -t NAME -- %s\n", strings.Join(in, " "))
				}
				proj = nil
			} else {
				proj = a.trimProject(proj, f, base)
			}
		}
		trusted = proj
		if filepath.Base(cmd) == "gh" {
			a.noteGHSignIn(f, in[1:])
		}
		sel = a.ghOwnLogin(f, cmd, in[1:], shimKeys(f, proj, ".", cmd, in[1:]))
		names, aliases = sel.names, sel.aliases
		if msg := gate.openMsg(); msg != "" && gate.proj.AppliesTo(filepath.Base(cmd)) {
			a.eprintf("ocluso: warning: %s\n", msg)
		}
		if gate.blocked() && gate.proj.AppliesTo(filepath.Base(cmd)) {
			a.denyProject(gate, "shim", strings.Join(in, " "), "")
		}
	}
	opts := runner.Options{ExcludePathDir: config.ShimDir(), PTY: "auto", Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stderr}
	// References in .env files apply only to commands the user chose for it.
	var env envGate
	useEnv := f != nil && contains(f.Settings.ExtraShims, filepath.Base(cmd))
	if useEnv && installs(filepath.Base(cmd), in[1:]) {
		useEnv = false
		opts.Env = map[string]string{}
		for v := range outerRefs() { // inside `npm run`, which has them
			opts.Env[v] = runner.Unset
		}
	}
	// Inside a script, another repository must not inherit this one's keys.
	// Between the packages of one repository that is the script's choice.
	if useEnv && (unsure != "" || envRoot(at) != envRoot(".")) {
		opts.Env = map[string]string{}
		for v := range outerRefs() {
			opts.Env[v] = runner.Unset
		}
	}
	if useEnv && unsure != "" {
		useEnv = false
		if g, err := a.lookupEnv(".", nil); err == nil && len(g.refs) > 0 {
			a.eprintf("ocluso: the keys of .env were not given to %s: %s. If you want that: ocluso run -- %s ...\n", filepath.Base(cmd), unsure, filepath.Base(cmd))
		}
	}
	if useEnv {
		if at, cwd := envDir(at), envDir("."); at != cwd {
			if g, err := a.lookupEnv(".", nil); err == nil && len(g.refs) > 0 {
				a.eprintf("ocluso: %s works in %s, so it does not get the keys of the .env in %s. If you want that: ocluso run -- %s ...\n", filepath.Base(cmd), printable(tilde(at)), printable(tilde(cwd)), filepath.Base(cmd))
			}
		}
		if env, err = a.lookupEnv(at, nil); err != nil {
			a.eprintf("ocluso: warning: %v (file ignored)\n", err)
			env = envGate{}
		}
		a.denyEnv(env, "shim", strings.Join(in, " "))
		for _, v := range refVars(env) {
			if _, set := os.LookupEnv(v); !set || dotenv.IsRef(os.Getenv(v)) {
				if a.blockRepoVar(v, filepath.Base(env.from[v]), filepath.Base(cmd), modeVars(filepath.Dir(env.from[v]))) {
					delete(env.refs, v)
					delete(env.open, v)
				}
			}
		}
	}
	// What a config file is linked for reaches its own program, installs included:
	// npm can't fetch a private package without its registry's key.
	linked := f != nil && a.addLinks(f, &env, filepath.Base(cmd), in[1:], "shim", strings.Join(in, " "))
	outer := outerRefs()
	for _, v := range env.drop {
		if outer[v] != "" && env.refs[v] == "" {
			if opts.Env == nil {
				opts.Env = map[string]string{}
			}
			opts.Env[v] = runner.Unset
		}
	}
	for v := range env.refs {
		delete(opts.Env, v) // addEnvRefs sees to an outer value
	}
	var injected []string
	res := ""
	if len(names) > 0 || len(env.sets) > 0 {
		a.lendFiles = true
		var r *resolved
		err := a.programGate(cmd, keysFor(f, names, env.refs))
		if err == nil {
			r, err = a.resolveTokens(f, names, aliases, false, filepath.Base(cmd))
		} else {
			err = fmt.Errorf("no key was given to %s: %w", filepath.Base(cmd), err)
		}
		if r != nil {
			defer r.keys.close()
			r.unnamed(f, trusted, aliases, filepath.Base(cmd))
		}
		if e := sel.enforce(r); e != nil {
			a.warnUnread(r)
			return exitErr, e
		}
		if e := a.goWithout(f, r, in); e != nil {
			return exitErr, e
		}
		if err != nil {
			a.eprintf("ocluso: warning: %v\n", err)
			a.settle(err)
		} else {
			if useEnv || linked {
				if err := a.addEnvRefs(f, r, env, false, true, filepath.Base(cmd)); err != nil {
					return exitErr, err
				}
				if err := a.goWithout(f, r, in); err != nil {
					return exitErr, err
				}
			}
			done, err := a.useStandIns(f, r, in, "", nil)
			if err != nil {
				before := len(r.names)
				dropStandIns(f, r)
				if sel.enforce(r) != nil || len(r.names) == before {
					return exitErr, fmt.Errorf("not run: %w", err)
				}
				a.eprintf("ocluso: key not given to %s: %v\n", filepath.Base(cmd), err)
				a.settle(err)
			} else {
				defer done()
			}
			a.markApproved(f, r)
			if r.standIn {
				res = "stand-in: " + r.env[standInEnv]
			}
			for v, x := range r.env {
				if opts.Env == nil {
					opts.Env = map[string]string{}
				}
				opts.Env[v] = x
			}
			r.keys.running()
			if len(r.used()) > 0 {
				opts.Secrets, opts.Mask, opts.RawStdout = r.secrets, true, a.kubeHelper(f, in)
				injected = r.used()
			}
			if l := given(r, env.links); len(l) > 0 {
				if err := a.dataGate(in, l); err != nil {
					return exitErr, err
				}
			}
		}
	}
	if opts.Tap = a.decoyTap("shim", in); opts.Tap != nil && a.Agent && !opts.Mask {
		opts.Mask = true // an agent's output goes through ocluso, to see decoys in it (signal 5)
	}
	if len(injected) == 0 {
		a.settleFailed()
		return runner.Run(in, opts) // nothing injected: plain exec, nothing to audit
	}
	id, start := audit.NewID(), time.Now()
	a.useID = id
	res = a.notePinned(res)
	a.audit(audit.Entry{ID: id, Event: "access", Via: "shim", Tokens: injected, Command: strings.Join(in, " "), Result: res}, opts.Secrets...)
	var hidden atomic.Int64
	opts.Hidden, opts.Path = &hidden, firstNonEmpty(a.pin, a.program)
	penv, stopRec := a.recorder(f, injected, opts.Base)
	for k, v := range penv {
		opts.Env[k] = v
	}
	code, err := runner.Run(in, opts)
	a.audit(audit.Entry{ID: id, Event: "end", Via: "shim", Tokens: injected, Command: strings.Join(in, " "),
		Result: fmt.Sprintf("exit %d", code), DurationMS: time.Since(start).Milliseconds(), Hidden: hidden.Load(), Hosts: stopRec()}, opts.Secrets...)
	return code, err
}

func (a *App) cmdCopy(in []string) error {
	if err := a.loosen("copying a value to the clipboard"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"clear-after", "", kString}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) != 1 {
		return usagef("usage: ocluso copy NAME [--clear-after 30s]")
	}
	if !a.stdinTTY() {
		return errors.New("copy is interactive-only (run it from a terminal)")
	}
	after := 30 * time.Second
	if s := p.str("clear-after"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d < time.Second || d > 10*time.Minute {
			return usagef("--clear-after must be between 1s and 10m")
		}
		after = d
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	t := f.Get(p.pos[0])
	if t == nil {
		return noToken(f, p.pos[0])
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	if t.AWSProfile != "" {
		return fmt.Errorf("%s has no stored value to copy", t.Name)
	}
	if t.KeyFile != nil {
		return fmt.Errorf("%s is a key file. To write it to disk: ocluso keep --back %s", t.Name, t.Name)
	}
	if t.Kube.Whole() {
		return fmt.Errorf("%s is a whole Kubernetes login, not one key. To write it back to your kubeconfig: ocluso kube restore %s", t.Name, t.Name)
	}
	a.want(t.Name)
	if err := copyRefused(t, ""); err != nil {
		return err
	}
	v, err := kr.Fetch(t.Name)
	if err != nil {
		return fmt.Errorf("cannot read %s from %s: %w", t.Name, storeLabel(kr.StoreName(t.Name)), err)
	}
	if err := copyRefused(t, v); err != nil {
		return err
	}
	if err := clip.Set(v); err != nil {
		return err
	}
	_ = clip.WriteMarker(config.ClipboardMarker(), t.Name, a.Now().Add(after))
	if err := spawnClearer(v, after); err != nil {
		a.eprintf("ocluso: warning: could not schedule clipboard clearing: %v\n", err)
	}
	a.audit(audit.Entry{Event: "copy", Via: "cli", Tokens: []string{t.Name}, Result: "clipboard, clears in " + after.String()})
	a.printf("Copied %s to the clipboard; it will be cleared in %s.\n", t.Name, after)
	return nil
}

// cmdAuditCopy lets the GUI record its own copy-to-clipboard events.
func (a *App) cmdAuditCopy(in []string) error {
	if len(in) != 1 {
		return usagef("usage: ocluso _audit-copy NAME")
	}
	a.audit(audit.Entry{Event: "copy", Via: "gui", Tokens: []string{in[0]}, Result: "clipboard, clears in 30s"})
	return nil
}

// spawnClearer starts a detached process that clears the clipboard later if
// it still holds our value. It receives only a SHA-256 digest, via stdin.
func spawnClearer(value string, after time.Duration) error {
	self, err := selfPath()
	if err != nil {
		return err
	}
	d := clip.Digest(value)
	cmd := exec.Command(self, "_clipclear", after.String())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = strings.NewReader(fmt.Sprintf("%x\n", d[:]))
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func (a *App) cmdClipClear(in []string) error {
	if len(in) != 1 {
		return nil
	}
	d, err := time.ParseDuration(in[0])
	if err != nil {
		return err
	}
	line, _ := bufio.NewReader(io.LimitReader(a.Stdin, 200)).ReadString('\n')
	var digest [32]byte
	b, err := hex.DecodeString(strings.TrimSpace(line))
	if err != nil || len(b) != 32 {
		return errors.New("bad digest")
	}
	copy(digest[:], b)
	// Wait on the wall clock, like the marker: a plain Sleep pauses while the
	// machine is asleep, so the marker would expire before the clipboard clears.
	for until := time.Now().Round(0).Add(d); ; {
		left := until.Sub(time.Now().Round(0))
		if left <= 0 {
			break
		}
		time.Sleep(min(left, 500*time.Millisecond))
	}
	cleared, err := clip.ClearIfUnchanged(digest)
	if cleared && err == nil {
		// Otherwise the marker may belong to a newer copy; it expires by itself.
		os.Remove(config.ClipboardMarker())
	}
	return err
}

func (a *App) refuseReveal(cmd string) error {
	a.audit(audit.Entry{Event: "denied", Via: "cli", Command: cmdline(), Result: "no command prints values"})
	return exitError{exitErr, fmt.Sprintf(`ocluso never prints token values (%q is not a command, on purpose).
  • To use a token:      ocluso run -t NAME -- <command>
  • To paste it somewhere (humans, interactive terminal): ocluso copy NAME   (auto-clears)
  • To see metadata:     ocluso list`, cmd)}
}

// shimSeenEnv lists, one "command<TAB>folder" a line, where shims sent a command
// in this chain of processes.
const shimSeenEnv = "OCLUSO_SHIM_SEEN"

// shimAgain notes where the shim for cmd sends it. When this shim already sent
// cmd somewhere higher up the chain, it returns the next cmd on PATH that no shim
// went to yet, so that a version manager and the shim can't hand it back and
// forth for ever. If there is no other, it is the same one again: make running
// make is not a loop.
func shimAgain(cmd string) (path string, again bool) {
	physical := func(d string) string {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			d = r
		}
		return filepath.Clean(d)
	}
	skip := physical(config.ShimDir())
	var found []string
	seenDir := map[string]bool{}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" {
			d = "."
		}
		pd := physical(d)
		if pd == skip || seenDir[pd] {
			continue
		}
		seenDir[pd] = true
		if fi, err := os.Stat(filepath.Join(d, cmd)); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			found = append(found, filepath.Join(d, cmd))
		}
	}
	if len(found) == 0 {
		return "", false
	}
	old := os.Getenv(shimSeenEnv)
	went := map[string]bool{}
	for _, l := range strings.Split(old, "\n") {
		if c, d, ok := strings.Cut(l, "\t"); ok && c == cmd {
			went[d] = true
		}
	}
	pick := found[0]
	if len(went) > 0 {
		for _, p := range found {
			if !went[physical(filepath.Dir(p))] {
				pick = p
				break
			}
		}
	}
	line := cmd + "\t" + physical(filepath.Dir(pick))
	if old != "" {
		line = old + "\n" + line
	}
	os.Setenv(shimSeenEnv, line)
	return pick, len(went) > 0
}

// recorder starts a hostlog proxy when one of the keys going to a command asks
// for its hosts to be noted. Its variables go into the command's environment;
// stop ends it and returns the hosts. A proxy the user already set stays, and
// then nothing is noted.
func (a *App) recorder(f *store.File, names []string, base []string) (map[string]string, func() []string) {
	none := func() []string { return nil }
	a.hostsAsked, a.hostsPassed = nil, nil // a process that runs several commands (the MCP server) starts over
	if f == nil {
		return nil, none
	}
	var rec []string // the keys that want their hosts noted
	for _, n := range names {
		if t := f.Get(n); t != nil && (t.RecordHosts || t.AskHosts) {
			rec = append(rec, n)
		}
	}
	if len(rec) == 0 {
		return nil, none
	}
	gate := a.newHostGate(f, rec) // nil: none of them asks before a new host
	r, err := hostlog.Start()
	if err != nil {
		a.eprintf("ocluso: warning: can't note where the key goes: %v\n", err)
		return nil, none
	}
	if base == nil {
		base = os.Environ()
	}
	env := r.Env(base)
	if env == nil {
		r.Stop()
		if gate != nil { // said each time: the question is what the user counts on
			a.eprintf("ocluso: a proxy is set already, so where the key goes isn't noted, and a new host isn't asked about\n")
		} else if a.firstToday("proxy-set", rec) {
			a.eprintf("ocluso: a proxy is set already, so where the key goes isn't noted (said once a day)\n")
		}
		return nil, none
	}
	if gate == nil {
		return env, r.Stop
	}
	r.Gate(gate.check)
	a.hostsAsked, a.hostsPassed = map[string]bool{}, gate.earlierHost
	for _, t := range gate.keys {
		a.hostsAsked[t.Name] = true
	}
	return env, func() []string {
		hosts := r.Stop()
		gate.done()
		return hosts
	}
}

// firstToday reports whether a note about these keys hasn't been given in the
// last 24 hours, and remembers that it is given now. When the record can't be
// read or written, the note is given: better said twice than not at all.
func (a *App) firstToday(note string, names []string) bool {
	p := filepath.Join(config.Dir(), "notes.json")
	said := map[string]time.Time{}
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &said)
	}
	now := a.Now()
	news := false
	for _, n := range names {
		k := note + "|" + n
		if t, ok := said[k]; !ok || now.Sub(t) >= 24*time.Hour {
			said[k], news = now, true
		}
	}
	for k, t := range said { // forget what is old
		if now.Sub(t) > 30*24*time.Hour {
			delete(said, k)
		}
	}
	if news {
		if b, err := json.Marshal(said); err == nil {
			_ = os.WriteFile(p, b, 0o600)
		}
	}
	return news
}
