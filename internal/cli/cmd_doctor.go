package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/broker"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/health"
	"github.com/DeeAjayi/ocluso/internal/keyring"
	"github.com/DeeAjayi/ocluso/internal/policy"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/record"
	"github.com/DeeAjayi/ocluso/internal/runner"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/shims"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
	"github.com/DeeAjayi/ocluso/internal/touchid"
)

// `ocluso doctor` answers "is everything working, and if not, what do I
// type?" It is offline, reads no stored value (but see lockedOverSSH) and
// never makes the user confirm anything.

type doctorCheck struct {
	ID     string `json:"id"` // the same for several findings of one kind
	Title  string `json:"title"`
	Status string `json:"status"` // ok | warn | fail
	Detail string `json:"detail"`
	Fix    string `json:"fix"` // what to type or do; "" if ok
	// The files the finding is about, if it only counts them.
	Files []toolFiles `json:"files,omitempty"`
}

// toolFiles are the files ocluso has a part in for one tool.
type toolFiles struct {
	Tool  string   `json:"tool"`
	Paths []string `json:"paths"`
}

type doctor struct {
	a      *App
	f      *store.File
	opts   setup.Options
	out    []doctorCheck
	shell  bool // started from a shell, whose PATH and variables can be judged
	wait   time.Duration
	status map[string]string // setup.Status

	kr      *keyring.Router // nil if there is none; the next three are what keychain found in it
	locked  []string        // tokens behind Touch ID
	inOP    int
	managed map[string][]string // secret manager -> tokens kept there
}

// doctorStep is one group of checks. The title is for --progress.
type doctorStep struct {
	title string
	run   func()
}

func (d *doctor) add(id, title, status, detail, fix string) {
	d.out = append(d.out, doctorCheck{ID: id, Title: title, Status: status, Detail: printable(detail), Fix: fix})
}
func (d *doctor) ok(id, title, detail string)        { d.add(id, title, "ok", detail, "") }
func (d *doctor) warn(id, title, detail, fix string) { d.add(id, title, "warn", detail, fix) }
func (d *doctor) fail(id, title, detail, fix string) { d.add(id, title, "fail", detail, fix) }

func (a *App) cmdDoctor(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}, {"quiet", "q", kBool}, {"progress", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso doctor [--json]")
	}
	if p.has("progress") && !p.has("json") {
		return usagef("--progress needs --json")
	}
	d := &doctor{a: a, wait: time.Second}
	// The desktop app and launchd have no shell around them; every shell sets SHLVL.
	d.shell = os.Getenv("SHLVL") != ""
	if d.opts, err = a.setupOptions(&args{}); err != nil {
		return err
	}
	steps := []doctorStep{{"File permissions", d.permissions}}
	if d.f, err = a.load(); err != nil {
		steps = append(steps, doctorStep{"Your list of keys", func() { d.unreadable(err) }})
	} else {
		steps = append(steps, []doctorStep{
			{"Keychain", func() { d.status = setup.Status(d.opts); d.keychain() }},
			{"Touch ID helper", d.touchID},
			{"Key files and SSH", d.keyFiles},
			{"Secret managers", d.managers},
			{"Keys", d.keys},
			{"Commands that get keys", d.shims},
			{"This terminal", d.onPath},
			{"Kubernetes", d.kube},
			{"Shell and AI agents", d.setup},
			{"MCP servers and git hooks", d.starts},
			{"Variables in this terminal", d.variables},
			{"Leftovers of tokenward", d.tokenward},
		}...)
	}
	steps = append(steps, []doctorStep{
		{"Where activity is sent", d.logTo},
		{"Installed ocluso", d.copies},
		{"Approved folders", d.approvals},
		{"Company policy", d.policy},
		{"ocluso's own settings", d.record},
		{"The broker", d.broker},
	}...)
	enc := json.NewEncoder(a.Stdout)
	enc.SetEscapeHTML(false) // fixes contain &&
	for i, s := range steps {
		if p.has("progress") {
			if err := enc.Encode(doctorProgress{i, len(steps), s.title}); err != nil {
				return err
			}
		}
		s.run()
	}

	code := exitOK
	for _, c := range d.out {
		switch {
		case c.Status == "fail":
			code = 2
		case c.Status == "warn" && code == exitOK:
			code = 1
		}
	}
	if p.has("json") {
		if !p.has("progress") { // there, each object is one line
			enc.SetIndent("", "  ")
		}
		if err := enc.Encode(map[string]any{"ok": code == exitOK, "checks": d.out}); err != nil {
			return err
		}
	} else {
		d.print(p.has("quiet"))
	}
	if code != exitOK {
		return exitError{code, ""}
	}
	return nil
}

// doctorProgress is a line of --progress, printed when a group of checks starts.
type doctorProgress struct {
	Done  int    `json:"done"` // groups finished
	Of    int    `json:"of"`
	Title string `json:"title"`
}

func (d *doctor) unreadable(err error) {
	if strings.Contains(err.Error(), store.ExtraFile) {
		p := d.path(filepath.Join(config.Dir(), store.ExtraFile))
		d.fail("settings", "Your list of keys", "its second file can't be read: "+err.Error(),
			"bring "+p+" back from a backup. Without one: mv "+p+" "+p+".damaged; then keys for your company's gateway and Kubernetes logins need their details again (ocluso doctor lists them)")
		return
	}
	d.fail("settings", "Your list of keys", "it can't be read: "+err.Error(),
		"repair "+d.path(config.TokensFile())+" in a text editor. It holds names and dates only; the values are safe in the keychain")
}

func (d *doctor) kube() {
	if d.f.Settings.KubeLost {
		d.fail("kube", "Kubernetes", "the list of contexts that are off-limits to AI agents is missing, so agents can't use any", "ocluso kube protect CONTEXT, for each of them   (none: ocluso kube unprotect CONTEXT)")
	}
}

func (d *doctor) print(quiet bool) {
	a := d.a
	var bad, good []doctorCheck
	for _, want := range []string{"fail", "warn"} {
		for _, c := range d.out {
			if c.Status == want {
				bad = append(bad, c)
			}
		}
	}
	for _, c := range d.out {
		if c.Status == "ok" {
			good = append(good, c)
		}
	}
	if quiet {
		good = nil
		if len(bad) == 0 {
			return
		}
	}
	switch len(bad) {
	case 0:
		a.printf("Everything works.\n\n")
	case 1:
		a.printf("1 thing needs attention.\n\n")
	default:
		a.printf("%d things need attention.\n\n", len(bad))
	}
	for _, c := range bad {
		a.printf("  %s %s: %s\n        Fix: %s\n\n", a.paint(a.Stdout, map[string]string{"fail": red, "warn": yellow}[c.Status], pad(c.Status, 5)), c.Title, c.Detail, c.Fix)
	}
	for _, c := range good {
		a.printf("  %s %s: %s\n", a.paint(a.Stdout, green, pad(c.Status, 5)), c.Title, c.Detail)
	}
}

var plainPath = regexp.MustCompile(`^[A-Za-z0-9_./~:@%+-]+$`)

// path writes a path the way it can be typed in a shell.
func (d *doctor) path(p string) string {
	if t := tilde(p); plainPath.MatchString(t) {
		return t
	}
	if printable(p) == p {
		return shellQuote(p)
	}
	// Control characters must not reach the terminal: zsh and bash read $'\033'.
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if c := p[i]; c < ' ' || c > '~' || c == '\'' || c == '\\' {
			fmt.Fprintf(&b, "\\%03o", c)
		} else {
			b.WriteByte(c)
		}
	}
	return "$'" + b.String() + "'"
}

// --- files -------------------------------------------------------------------

func (d *doctor) permissions() {
	const id, title = "permissions", "File permissions"
	dir := config.Dir()
	fi, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		d.ok(id, title, "nothing saved yet")
		return
	}
	if err != nil {
		d.fail(id, title, err.Error(), "sudo chown -R \"$(id -un)\" "+d.path(dir)+" && chmod -R u+rwX,go-rwx "+d.path(dir))
		return
	}
	// Nobody else may change these; the second group also names your keys.
	open := []string{dir, config.ShimDir(), filepath.Dir(config.ShellInit()), config.ShellInit(), config.SetupManifest()}
	private := []string{config.TokensFile(), filepath.Join(dir, store.ExtraFile), config.TrustedProjects(), filepath.Join(dir, "audit.log"), filepath.Join(dir, "audit-uses.json")}
	if old, err := filepath.Glob(filepath.Join(dir, "audit.log.[1-9]")); err == nil {
		private = append(private, old...)
	}
	for _, c := range shims.List(config.ShimDir()) {
		open = append(open, filepath.Join(config.ShimDir(), c))
	}
	var foreign, writable, readable []string
	for i, p := range append(open, private...) {
		if fi, err = os.Stat(p); err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case ok && int(st.Uid) != os.Getuid() && os.Getuid() != 0:
			foreign = append(foreign, tilde(p))
		case fi.Mode().Perm()&0o022 != 0:
			writable = append(writable, tilde(p))
		case i >= len(open) && fi.Mode().Perm()&0o044 != 0:
			readable = append(readable, tilde(p))
		}
	}
	lock := "chmod -R go-rwx " + d.path(dir)
	switch {
	case len(foreign) > 0:
		d.fail(id, title, "another user owns "+shorten(foreign, 3), "sudo chown -R \"$(id -un)\" "+d.path(dir))
	case len(writable) > 0:
		d.fail(id, title, "other users of this computer can change "+shorten(writable, 3), lock)
	case len(readable) > 0:
		d.warn(id, title, "other users of this computer can read the names of your keys in "+shorten(readable, 3), lock)
	default:
		d.ok(id, title, "only you can change ocluso's files")
	}
}

// --- keys --------------------------------------------------------------------

func (d *doctor) keychain() {
	const id, title = "keychain", "Keychain"
	kr, err := d.a.keyring()
	if err != nil {
		d.fail(id, title, err.Error(), "ocluso backend")
		return
	}
	d.kr, d.managed = kr, map[string][]string{}
	var ask []string
	elsewhere := 0
	for _, t := range d.f.Tokens {
		switch s := kr.StoreName(t.Name); {
		case t.AWSProfile != "":
		case t.Incomplete():
			d.fail("values", t.Name, "its details are missing from "+store.ExtraFile+", so it is not used",
				"bring that file back from a backup, or: ocluso edit "+t.Name+" --base-url URL for a company gateway's key, ocluso kube for a Kubernetes login")
		case s == touchid.StoreName:
			d.locked = append(d.locked, t.Name)
		case s == keyring.OnePasswordName:
			d.inOP++
		case !keyring.Quiet(s):
			elsewhere++
			d.managed[s] = append(d.managed[s], t.Name)
		default:
			ask = append(ask, t.Name)
		}
	}
	const probe = "ocluso-doctor" // not there, but the keychain must say so
	if len(ask) == 0 && keyring.Quiet(kr.NewName) {
		kr.Assign(probe, kr.NewName)
		ask = append(ask, probe)
	}
	var missing, there []string
	stored := 0
	for i, r := range d.probe(ask, kr.For) {
		switch {
		case r.err != nil:
			err = r.err
		case r.has:
			stored++
			if ask[i] != probe && kr.StoreName(ask[i]) == keyring.PlatformDefault() {
				there = append(there, ask[i])
			}
		case ask[i] != probe:
			missing = append(missing, ask[i])
		}
	}
	switch {
	case errors.Is(err, keyring.ErrSlow):
		d.warn(id, title, "it did not answer within a second", "run ocluso doctor again; if this stays, log out and in again")
	case err != nil && runtime.GOOS == "linux":
		d.fail(id, title, err.Error(), "install libsecret-tools and a keyring such as gnome-keyring, then log in again")
	case err != nil:
		d.fail(id, title, "it can't be reached: "+err.Error(), "log out and in again. In an agent's sandbox, run ocluso doctor in your own terminal")
	case d.lockedOverSSH(kr, stored):
		d.fail(id, title, "it is locked, as usual over SSH, so commands get no keys here", "security unlock-keychain")
	default:
		detail := plural(stored, "key") + " stored"
		if d.inOP > 0 {
			detail += fmt.Sprintf(", %d in 1Password (not checked: it would ask for Touch ID)", d.inOP)
		}
		if len(d.locked) > 0 {
			detail += fmt.Sprintf(", %d behind Touch ID", len(d.locked))
		}
		if elsewhere > 0 {
			detail += fmt.Sprintf(", %d in another secret manager (not checked)", elsewhere)
		}
		d.ok(id, title, detail)
	}
	for _, n := range missing {
		d.fail("values", n, "it has no stored value", "ocluso rotate "+n+"   (or, if you no longer need it: ocluso rm "+n+")")
	}
	if err == nil {
		d.sealing(there)
	}
}

// sealing says whether the values of Standard keys are encrypted with the
// signed helper's secret, so that a direct read of the keychain gives nothing usable,
// and if not, why. It asks for nothing.
func (d *doctor) sealing(names []string) {
	const id, title = "encrypted", "Keychain encryption"
	k := d.a.standard()
	if k == nil || len(names) == 0 {
		return
	}
	sealed, plain, slow := 0, 0, 0
	var cant error // opening one of them, as a command would
	for i, r := range d.raw(k, names) {
		switch {
		case r.err != nil:
			slow++
		case keyring.IsSealed(r.v):
			if sealed++; sealed == 1 {
				_, cant = k.Open(names[i], r.v)
			}
		default:
			plain++
		}
	}
	if sealed == 0 && testNoSeal() {
		return // the tests that don't seal
	}
	why := k.Sealing()
	read := "any program running as you can read " + map[bool]string{true: "it", false: "them"}[plain == 1] + " with `security`"
	switch {
	case sealed > 0 && cant != nil:
		d.fail(id, title, plural(sealed, "key")+" encrypted by ocluso as its developer signed it, which this copy can't open: "+cant.Error(),
			"use the ocluso from the app, or Homebrew's at the same version. To store them plain first, with that one: ocluso migrate --to keychain --plain")
	case plain == 0 && slow == 0:
		d.ok(id, title, plural(sealed, "key")+" encrypted with ocluso's helper: a direct read of the keychain gives encrypted bytes only")
	case k.Plain && !testNoSeal():
		d.ok(id, title, plural(plain, "key")+" kept plain, as you chose: "+read+". To encrypt them: ocluso migrate --to keychain --encrypted")
	case why == nil:
		d.ok(id, title, fmt.Sprintf("%d encrypted, %s at the next use", sealed, plural(plain, "key")+" will be encrypted"))
	case errors.Is(why, touchid.ErrCantTie):
		d.ok(id, title, plural(plain, "key")+" plain. This copy of ocluso isn't signed by its developer, so it can't encrypt them, and "+read)
	case !errors.As(why, new(touchid.OtherCopy)):
		d.ok(id, title, plural(plain, "key")+" plain: "+why.Error()+". So "+read)
	default:
		d.warn(id, title, plural(plain, "key")+" stay plain, and "+read+": "+why.Error(), "update or remove that copy: then they are encrypted at their next use")
	}
}

type rawValue struct {
	v   string
	err error
}

// raw reads the items as the keychain holds them, several at a time, to tell
// sealed from plain. The values go no further.
func (d *doctor) raw(k *keyring.Sealed, names []string) []rawValue {
	out := make([]rawValue, len(names))
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			out[i].v, out[i].err = keyring.GetWithin(k.Inner, n, d.wait)
		}()
	}
	wg.Wait()
	return out
}

// managers looks at the other places keys are kept in.
func (d *doctor) managers() {
	for _, m := range sortedStores(d.managed) {
		src := sources.ByID(m)
		if src == nil {
			d.fail("sources", m, "this ocluso does not know the place where "+shorten(d.managed[m], 4)+" is kept", "update ocluso")
		} else if !src.Installed(d.a.sourceOptions()) {
			d.fail("sources", src.Name, "its command-line tool is not installed, so "+shorten(d.managed[m], 4)+" can't be used",
				sources.Ready(m, true, d.a.sourceOptions()).Fix)
		}
	}
	if d.inOP > 0 {
		if _, err := keyring.OnePasswordBinary(); err != nil {
			d.fail("1password", "1Password", "its command line tool (op) is not installed, so "+plural(d.inOP, "key")+" can't be used", "brew install 1password-cli")
		}
	}
}

// keyFiles looks at what belongs to key files: their boxes, and ssh's settings.
func (d *doctor) keyFiles() {
	if d.kr == nil { // nothing can be used, which keychain said
		return
	}
	ssh := 0
	for _, t := range d.f.Tokens {
		if t.Kube != nil && t.Kube.Box != "" {
			if _, err := os.Stat(boxPath(t.Kube.Box)); err != nil {
				d.fail("key-files", t.Name, "its login is missing from "+tilde(filepath.Dir(boxPath("x"))), "get a new login into your kubeconfig, then: ocluso kube move")
			}
		}
		if t.KeyFile == nil {
			continue
		}
		if t.SSH() {
			ssh++
		}
		if _, err := os.Stat(boxPath(t.KeyFile.Box)); err != nil {
			d.fail("key-files", t.Name, "its file is missing from "+tilde(filepath.Dir(boxPath("x"))), "get it from a backup of that folder, or a new key")
		}
	}
	if ssh > 0 && !sshOn() {
		d.fail("ssh", "SSH", "ssh doesn't ask ocluso, so it can't use "+plural(ssh, "key")+" that ocluso holds", "ocluso ssh on")
	} else if b, _ := os.ReadFile(sshConfig()); ssh > 0 && !strings.Contains(string(b), currentLines()) {
		d.warn("ssh", "SSH", "ocluso's lines in ~/.ssh/config are out of date, so ssh may not find its keys", "ocluso ssh on")
	} else if ssh > 0 {
		d.ok("ssh", "SSH", plural(ssh, "key")+" in ocluso")
	}
}

func currentLines() string { l, _ := sshLines(); return l }

// touchID looks at the keys behind Touch ID without asking for any.
func (d *doctor) touchID() {
	const id, title = "touch-id", "Touch ID"
	names := d.locked
	if len(names) == 0 {
		return
	}
	if _, err := touchid.Helper(); err != nil {
		d.fail(id, title, err.Error(), "reinstall ocluso")
		return
	}
	b, err := d.a.touch()
	if err != nil {
		d.fail(id, title, err.Error(), "ocluso backend")
		return
	}
	var there []string
	for i, r := range d.probe(names, func(string) (keyring.Backend, error) { return b.Inner, nil }) {
		if r.err == nil && r.has {
			there = append(there, names[i])
		}
		if r.err == nil && !r.has {
			fix := "ocluso rotate " + names[i]
			if d.f.Get(names[i]).KeptIn != "" {
				fix = "ocluso edit " + names[i] + " --touch-id"
			}
			d.fail("values", names[i], "its Touch ID copy is missing from this keychain", fix)
		}
	}
	if len(there) > 0 {
		d.touchTied(b, there)
	}
	for i, r := range d.probe(names, func(string) (keyring.Backend, error) {
		return keyring.Open(config.KeychainService())
	}) {
		if r.err == nil && r.has {
			d.warn(id, names[i], "a copy that doesn't ask for Touch ID is still in the keychain", "ocluso edit "+names[i]+" --touch-id")
		}
	}
}

// touchTied says why another program could still load the locks of Touch ID
// keys. Copies made elsewhere by hand or by an older ocluso are tied when they
// are next opened, so that alone is no warning.
func (d *doctor) touchTied(b *touchid.Backend, names []string) {
	loose := 0
	for _, n := range names {
		if s, err := b.Inner.Get(n); err == nil && !touchid.Tied(s) {
			loose++
		}
	}
	switch err := b.Tieable(); {
	case loose == 0:
		d.ok("touch-id", "Touch ID", plural(len(names), "key")+" that only ocluso's own helper can open")
	case err == nil:
		d.ok("touch-id", "Touch ID", plural(loose, "key")+" will be tied to ocluso's own helper at the next use")
	case errors.Is(err, touchid.ErrCantTie):
		d.ok("touch-id", "Touch ID", plural(len(names), "key")+". This copy of ocluso isn't signed by its developer, so another program could ask for Touch ID to open them")
	default:
		d.warn("touch-id", "Touch ID", "another program could ask for Touch ID to open "+plural(loose, "key")+": "+err.Error(), "ocluso doctor")
	}
}

type probed struct {
	has bool
	err error
}

// probe asks which names have a stored value, several at a time.
func (d *doctor) probe(names []string, open func(string) (keyring.Backend, error)) []probed {
	out := make([]probed, len(names))
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			b, err := open(n)
			if err == nil {
				out[i].has, err = keyring.Has(b, n, d.wait)
			}
			out[i].err = err
		}()
	}
	wg.Wait()
	return out
}

// lockedOverSSH tries to read one value, and drops it. Only there: an SSH
// session can't show a password window, so a locked keychain just says no.
func (d *doctor) lockedOverSSH(kr *keyring.Router, stored int) bool {
	if runtime.GOOS != "darwin" || os.Getenv("SSH_CONNECTION") == "" || stored == 0 {
		return false
	}
	for _, t := range d.f.Tokens {
		if t.AWSProfile == "" && kr.StoreName(t.Name) == "macos-keychain" {
			_, err := kr.Get(t.Name)
			return err != nil && !errors.Is(err, keyring.ErrNotFound)
		}
	}
	return false
}

func (d *doctor) keys() {
	for _, t := range d.f.Tokens {
		// An ocluso older than 0.3 drops the address when it saves.
		if t.From == "" && sources.ByID(t.Store) != nil {
			d.fail("keys", t.Name, "it is kept in "+storeLabel(t.Store)+", but its address is missing from ocluso's settings", "ocluso edit "+t.Name+" --from REFERENCE   (examples: ocluso sources)")
		}
	}
	bad := 0
	for _, t := range d.f.Tokens {
		r := health.Evaluate(t, d.a.Now(), d.f.EffectiveWarnDays(t))
		if r.Level != health.Warning && r.Level != health.Critical || len(r.Reasons) == 0 {
			continue
		}
		bad++
		fix := fixFor(tokenView{Token: t, Health: r})
		status := "warn"
		if r.Status == "expired" || r.Status == "invalid" {
			status = "fail"
		}
		d.add("keys", t.Name, status, strings.Join(r.Reasons, "; "), fix)
	}
	switch {
	case len(d.f.Tokens) == 0:
		d.warn("keys", "Keys", "none stored yet", "ocluso start")
	case bad == 0:
		d.ok("keys", "Keys", "none has expired, failed its last check or is due for replacement")
	}
	if n := len(openSensitive(d.f)); n > 0 {
		d.ok("protect", "Production, admin and GitHub push keys", plural(n, "key")+" can be used by any program that asks. To change that: ocluso protect")
	}
	if left, old := unreplaced(d.f); left+old > 0 {
		d.ok("replace", "Keys that were in plain text", unreplacedLine(left, old))
	}
}

// --- programs ----------------------------------------------------------------

func (d *doctor) shims() {
	const id, title = "shims", "Commands that get keys"
	cmds := d.f.Commands()
	if len(cmds) == 0 {
		d.ok(id, title, "none yet (ocluso edit NAME --for COMMAND)")
		return
	}
	var broken, gone []string
	tried := map[string]bool{}
	for _, c := range cmds {
		bin := shims.Target(config.ShimDir(), c)
		if bin == "" {
			broken = append(broken, c)
			continue
		}
		works, done := tried[bin]
		if !done {
			works = d.works(bin)
			tried[bin] = works
		}
		if !works {
			gone = append(gone, bin)
		}
	}
	switch {
	case len(gone) > 0:
		d.fail(id, title, "they start "+tilde(gone[0])+", which is gone or broken, so they run without keys", "ocluso setup")
	case len(broken) > 0:
		d.fail(id, title, "the link is missing or damaged for "+strings.Join(broken, ", "), "ocluso shims sync")
	default:
		d.ok(id, title, strings.Join(cmds, ", "))
	}
}

// works reports whether bin is an ocluso that runs.
func (d *doctor) works(bin string) bool {
	fi, err := os.Stat(bin)
	if err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
		return false
	}
	if self, err := os.Executable(); err == nil {
		if me, err := os.Stat(self); err == nil && os.SameFile(me, fi) {
			return true
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), d.wait/2)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	return ctx.Err() != nil || err == nil && strings.HasPrefix(string(out), "ocluso ") // slow is not broken
}

// pathDirs are the folders on PATH, in order, with symlinks resolved.
func pathDirs() []string {
	var out []string
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if p != "" {
			out = append(out, physical(p))
		}
	}
	return out
}

func isProgram(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

func (d *doctor) onPath() {
	const id, title = "path", "This terminal"
	cmds := d.f.Commands()
	if !d.shell || len(cmds) == 0 {
		return
	}
	shimDir, dirs := physical(config.ShimDir()), pathDirs()
	var around []string
	for _, c := range cmds {
		for _, dir := range dirs {
			if dir == shimDir {
				break
			}
			if isProgram(filepath.Join(dir, c)) {
				around = append(around, c+" runs "+tilde(filepath.Join(dir, c)))
				break
			}
		}
	}
	prepend := "export PATH=" + shellQuote(config.ShimDir()) + ":\"$PATH\""
	if filepath.Base(d.opts.Shell) == "fish" {
		prepend = "set -gx PATH " + shellQuote(config.ShimDir()) + " $PATH"
	}
	switch {
	case !contains(dirs, shimDir) && d.status["shell"] == "left out":
		d.ok(id, title, "left as it is, as you chose: here, start what needs a key with `ocluso run -- COMMAND` (connect it: ocluso setup --only shell)")
	case !contains(dirs, shimDir) && d.status["shell"] != "set up":
		d.fail(id, title, "commands get no keys: your shell is not connected to ocluso", "ocluso setup, then open a new terminal")
	case !contains(dirs, shimDir):
		d.fail(id, title, "commands get no keys: it was opened before ocluso was set up", prepend+"   (or open a new terminal)")
	case len(around) > 0:
		d.fail(id, title, "commands get no keys: "+shorten(around, 3)+" instead of going through ocluso",
			prepend+"   (if new terminals do this too, move the ocluso lines to the end of your shell file)")
	default:
		d.ok(id, title, "commands go through ocluso")
	}
}

// copies reports when several different oclusos are installed: an upgrade
// then changes only one of them.
func (d *doctor) copies() {
	const id, title = "installs", "Installed ocluso"
	if !d.shell {
		return
	}
	seen := map[string]bool{}
	var found []string
	for _, dir := range pathDirs() {
		p := filepath.Join(dir, "ocluso")
		if real := physical(p); isProgram(p) && !seen[real] {
			seen[real] = true
			found = append(found, p)
		}
	}
	switch {
	case len(found) == 0:
		bin, _ := selfPath()
		d.warn(id, title, "it is not on this terminal's PATH", "export PATH=\"$PATH\":"+shellQuote(filepath.Dir(bin))+"   (add this to your shell file, too)")
	case len(found) > 1:
		// Keep the one Homebrew manages, else the one that runs now. The others
		// become links to it: apps and git hooks start ocluso by its full path.
		keep := found[0]
		for _, p := range found {
			if strings.Contains(physical(p), "/Cellar/") {
				keep = p
				break
			}
		}
		var shown, fix []string
		for _, p := range found {
			shown = append(shown, tilde(p))
			if p != keep {
				fix = append(fix, d.relink(keep, p))
			}
		}
		d.warn(id, title, fmt.Sprintf("there are %d: %s. The first one runs, and an upgrade may change the other", len(found), strings.Join(shown, ", ")),
			strings.Join(fix, " && ")+"   (makes every path start the same one)")
	default:
		d.ok(id, title, Version+", "+tilde(found[0]))
	}
}

// relink is the command that makes path start the ocluso at target.
func (d *doctor) relink(target, path string) string {
	dir, mk := filepath.Dir(path), ""
	if _, err := os.Stat(dir); err != nil {
		mk = "mkdir -p " + d.path(dir) + " && "
	} else if syscall.Access(dir, 2) != nil {
		mk = "sudo "
	}
	return mk + "ln -sf " + d.path(target) + " " + d.path(path)
}

// starts checks the programs that MCP settings and git hooks start: each
// holds the full path of an ocluso. Nothing found in these files is run.
func (d *doctor) starts() {
	const id, title = "starts", "MCP servers and git hooks"
	self, err := selfPath()
	if err != nil {
		return
	}
	configs := setup.MCPConfigs(config.Home())
	roots := map[string]bool{repoRoot("."): true}
	for _, dir := range setup.ClaudeFolders(config.Home()) {
		if !gone(dir) {
			roots[repoRoot(dir)] = true
		}
	}
	delete(roots, physical(config.Home()))
	for _, r := range keys(roots) {
		configs = append(configs, setup.ProjectMCPConfigs(r)...)
	}
	lost := map[string][]string{} // missing program -> servers that need it
	n := 0
	for _, c := range configs {
		entries, _ := setup.ListMCP(c)
		for _, e := range entries {
			if !filepath.IsAbs(e.Bin) || len(e.Args) == 0 || e.Off {
				continue
			}
			// A project's file can name any path; only a start you approved counts.
			if e.Folder != "" && !approvedStart(d.f, e) {
				continue
			}
			n++
			if !isProgram(e.Bin) {
				lost[e.Bin] = append(lost[e.Bin], displayName(e.Name)+" ("+e.App+")")
			}
		}
	}
	for _, bin := range sortedStores(lost) {
		fix := d.relink(self, bin)
		if strings.Contains(bin, "/Cellar/") { // Homebrew's own folder
			fix = "in those settings, replace " + d.path(bin) + " with " + d.path(self)
		}
		d.fail(id, "MCP servers", shorten(lost[bin], 4)+" can't start: "+tilde(bin)+" is gone", fix)
	}
	hooks := map[string]string{}
	for hook, dir := range d.f.Settings.CommitHooks {
		hooks[hook] = dir
	}
	if r := repoRoot("."); r != physical(config.Home()) {
		if h := filepath.Join(r, ".git", "hooks", "pre-commit"); hooks[h] == "" {
			hooks[h] = r
		}
	}
	for _, hook := range sortedKeys(hooks) {
		bin := commitcheck.HookStarts(hook)
		if bin == "" {
			continue
		}
		n++
		if !isProgram(bin) {
			d.warn(id, "Git hook", "commits in "+tilde(hooks[hook])+" may not be checked for keys: "+tilde(bin)+" is gone",
				"(cd "+d.path(hooks[hook])+" && ocluso commit-check --install)")
		}
	}
	if n > 0 && d.out[len(d.out)-1].ID != id {
		d.ok(id, title, "they start an ocluso that is there")
	}
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// approvedStart reports whether `mcp-run` would start this server.
func approvedStart(f *store.File, e setup.MCPEntry) bool {
	if e.Args[0] != "mcp-run" {
		return false
	}
	p, err := parse(e.Args[1:], []spec{{"home", "", kString}}, true)
	return err == nil && len(p.after) > 0 && len(e.Env)+len(e.Placeholders) > 0 && allowedMCP(f, p.after, e.Env)
}

func (d *doctor) setup() {
	const id, title = "setup", "Shell and AI agents"
	man, err := setup.LoadManifest(d.opts)
	if err != nil {
		d.warn(id, title, "ocluso's record of what it changed is damaged", "rm "+d.path(config.SetupManifest())+" && ocluso setup")
		return
	}
	// What setup recorded counts; without a record, go by the files themselves.
	recorded := map[string]bool{}
	if man != nil {
		for _, r := range man.Files {
			recorded[r.Component] = true
		}
	}
	var on, off, connected, left []string
	detected := setup.Detected(d.opts)
	for _, c := range setup.Components {
		switch {
		case recorded[c] || man == nil && d.status[c] != "not set up" && d.status[c] != "n/a":
			on = append(on, c)
			connected = append(connected, shownTool(c))
		case d.status[c] == "left out": // the user's choice, so nothing is missing
			left = append(left, shownTool(c))
		case detected[c]:
			off = append(off, shownTool(c))
		}
	}
	if len(on) == 0 {
		d.warn(id, title, "not connected yet", "ocluso setup")
		return
	}
	o := d.opts
	o.Only = on
	if man != nil && man.Bin != "" {
		if !d.works(man.Bin) {
			d.fail(id, title, "they start "+tilde(man.Bin)+", which is gone or broken", "ocluso setup")
			return
		}
		o.Bin = man.Bin // this may be another copy, such as the one in the app
	}
	changes, err := setup.PlanSetup(o)
	switch {
	case err != nil:
		d.warn(id, title, err.Error(), "repair that file, then: ocluso setup")
	case len(changes) > 0:
		detail, files := outdated(changes)
		d.warn(id, title, detail, "ocluso setup")
		d.out[len(d.out)-1].Files = files
	default:
		detail := strings.Join(connected, ", ") + " connected"
		if len(off) > 0 {
			detail += "; not connected: " + strings.Join(off, ", ") + " (ocluso setup)"
		}
		if len(left) > 0 {
			detail += "; left out, as you chose: " + strings.Join(left, ", ")
		}
		d.ok(id, title, detail)
	}
	if contains(on, "claude") && claudeHooksOff() {
		d.warn("claude-hooks", "Claude Code", claudeHooksNote, "ask the people who manage this machine to allow ocluso's hooks")
	}
}

// outdated says in one line who has an old or missing part of ocluso, and lists
// the files for each.
func outdated(changes []setup.Change) (detail string, files []toolFiles) {
	var paths, tools []string
	updated, sh := false, false
	for _, c := range changes {
		updated = updated || c.Untouched // nobody changed it since setup, so ocluso did
		paths = append(paths, c.Display)
		name := setup.ToolNames[c.Component]
		if n := len(files); n == 0 || files[n-1].Tool != name { // a tool's files come together
			files = append(files, toolFiles{Tool: name})
			if c.Component == "shell" {
				sh = true
			} else {
				tools = append(tools, name)
			}
		}
		last := &files[len(files)-1]
		last.Paths = append(last.Paths, printable(c.Display))
	}
	var who []string
	if sh {
		who = append(who, "your shell")
	}
	if len(tools) > 2 || sh && len(tools) == 2 {
		who = append(who, fmt.Sprintf("%d AI tools", len(tools)))
	} else {
		who = append(who, tools...)
	}
	where := strings.Join(paths, ", ")
	if len(paths) > 3 {
		where = fmt.Sprintf("%d files", len(paths))
	}
	if !updated {
		return fmt.Sprintf("ocluso's part is missing or out of date for %s (%s)", strings.Join(who, " and "), where), files
	}
	use := "use"
	if len(files) == 1 {
		use = "uses"
	}
	return fmt.Sprintf("ocluso was updated, but %s still %s the older setup (%s)", strings.Join(who, " and "), use, where), files
}

// --- leftovers ---------------------------------------------------------------

// variables finds keys this shell holds in plain text. Stored values are not
// read: a variable is recognised by its name, or as a value rotated out.
func (d *doctor) variables() {
	const id = "variables"
	if !d.shell || os.Getenv(runner.ActiveEnv) != "" { // under `ocluso run` they belong there
		return
	}
	var exported []rcscan.Finding
	var files []string
	scanned := false
	bad := 0
	for _, kv := range os.Environ() {
		name, v, _ := strings.Cut(kv, "=")
		if len(v) < 8 || !store.ValidEnvName(name) || strings.HasPrefix(v, "ocluso://") {
			continue
		}
		detail := ""
		if t, at := d.f.Retired(v); t != nil {
			detail = fmt.Sprintf("this terminal holds an old value of %s, replaced on %s", t.Name, at.Local().Format("2 Jan 2006"))
		} else if t := d.f.ByEnv(name); t != nil {
			detail = "this terminal holds it in plain text, so every program started here can read it"
			if t.Name != name {
				detail += " (stored as " + t.Name + ")"
			}
		} else {
			continue
		}
		bad++
		if !scanned {
			exported, files, scanned = rcscan.Scan(config.Home()), rcscan.Files(config.Home()), true
		}
		fix := "unset " + name
		if filepath.Base(d.opts.Shell) == "fish" {
			fix = "set -e " + name
		}
		for _, x := range exported {
			if x.Name != name {
				continue
			}
			at := fmt.Sprintf("%s:%d", x.File, x.Line)
			if ok, _ := rcscan.CanRemove(x, files); ok {
				fix = "ocluso cleanup " + d.path(at) + " && " + fix
			} else {
				fix = fmt.Sprintf("take it out of line %d of %s by hand, then: %s", x.Line, printable(tilde(x.File)), fix)
			}
			break
		}
		d.warn(id, "$"+name, detail, fix)
	}
	if bad == 0 {
		d.ok(id, "Variables", "no stored key is in plain text in this terminal")
	}
}

// record is how ocluso's record of its settings stands (record.go).
func (d *doctor) record() {
	const id, title = "record", "ocluso's own settings"
	r, _ := record.Read(recordPath())
	state, why := recordCheck()
	list, _ := outsideChanges()
	switch {
	case state == record.Broken:
		d.fail(id, title, "ocluso's record of them doesn't check out ("+why+"), so AI agents get no keys", "look at what changed, then: ocluso changes accept")
	case len(list) > 0:
		d.warn(id, title, plural(len(list), "change")+" made outside ocluso don't count", "ocluso changes")
	case r == nil:
		d.ok(id, title, "no record yet; ocluso makes one the next time it reads them")
	case r.By == record.ByChecksum:
		d.ok(id, title, "nothing changed outside ocluso, as far as a checksum can tell. Without the signed Touch ID helper, a program that rewrote the record as well wouldn't be noticed")
	default:
		d.ok(id, title, "nothing changed outside ocluso; the record is vouched for by the Touch ID helper")
	}
}

func (d *doctor) policy() {
	const id, title = "policy", "Company policy"
	pol, st := policy.Current()
	ask := "ask the person who manages this computer"
	if pol.Contact != "" {
		ask = "ask " + printable(pol.Contact)
	}
	switch {
	case st.Err != nil:
		d.fail(id, title, "it can't be read, so no command gets a key: "+st.Err.Error(), ask+" to repair "+st.Path)
	case st.Ignored != "":
		d.warn(id, title, "it is ignored, so its rules don't apply: "+st.Ignored, ask+". The file and its folders must belong to root, and only root may change them")
	case st.Exists:
		text := "in force (ocluso policy shows it)"
		if len(pol.Approve) > 0 {
			text += "; AI agents need a person's approval for " + printable(strings.Join(pol.Approve, ", "))
			if _, err := pol.CA(); err != nil {
				d.warn(id, title, "AI agents can't get approvals: "+printable(err.Error()), ask)
				return
			}
		}
		d.ok(id, title, text)
	}
}

func (d *doctor) approvals() {
	const id, title = "approvals", "Approved folders"
	tr, err := project.LoadTrust(config.TrustedProjects())
	if err != nil {
		p := d.path(config.TrustedProjects())
		d.fail(id, title, "the list is damaged, so no repository's .ocluso.toml is used", "rm "+p+", then run ocluso trust in each repository")
		return
	}
	var gone, fix, all []string
	for p := range tr.Projects {
		all = append(all, p)
	}
	for p := range tr.EnvFiles {
		all = append(all, p)
	}
	for p := range tr.Files {
		all = append(all, p)
	}
	for _, p := range all {
		dir := filepath.Dir(p)
		// A disk that is not plugged in now is not a deleted folder.
		if parts := strings.SplitN(dir, "/", 4); len(parts) > 2 && (parts[1] == "Volumes" || parts[1] == "mnt" || parts[1] == "media") {
			continue
		}
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			gone = append(gone, p)
		}
	}
	sort.Strings(gone)
	if len(gone) == 0 {
		detail := "none"
		if n := len(all); n > 0 {
			detail = plural(n, "approval") + ", nothing to tidy up"
		}
		d.ok(id, title, detail)
		return
	}
	var dirs []string
	for i, p := range gone {
		dirs = append(dirs, tilde(filepath.Dir(p)))
		if i < 10 {
			fix = append(fix, "ocluso untrust "+d.path(p))
		}
	}
	d.warn(id, title, "no longer there: "+shorten(dirs, 3), strings.Join(fix, " && "))
}

// tokenward looks for what is left from before the rename. It suggests one
// step at a time, in the order that loses nothing.
func (d *doctor) tokenward() {
	const id, title = "tokenward", "Leftovers of tokenward"
	dir := config.LegacyDir()
	if physical(dir) == physical(config.Dir()) {
		return
	}
	var marked []string
	for _, f := range rcscan.DefaultFiles {
		p := filepath.Join(config.Home(), f)
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), ">>> tokenward >>>") {
			marked = append(marked, tilde(p))
		}
	}
	_, merr := os.Stat(filepath.Join(dir, "setup-manifest.json"))
	old, oldErr := store.Load(filepath.Join(dir, "tokens.json"))
	if oldErr != nil {
		old = &store.File{}
	}
	var copyOver, drop, outdated, newer, other []string
	var ask []string
	for _, t := range old.Tokens {
		if t.AWSProfile != "" { // nothing in the keychain, but the entry itself
			if d.f.Get(t.Name) == nil {
				copyOver = append(copyOver, t.Name)
			}
		} else if keyring.Quiet(firstNonEmpty(t.Store, keyring.PlatformDefault())) {
			ask = append(ask, t.Name)
		}
	}
	for i, r := range d.probe(ask, func(n string) (keyring.Backend, error) {
		return keyring.OpenLegacy(firstNonEmpty(old.Get(n).Store, keyring.PlatformDefault()), "")
	}) {
		n := ask[i]
		was, now := old.Get(n), d.f.Get(n)
		switch {
		case r.err != nil || !r.has:
		case now == nil:
			copyOver = append(copyOver, n)
		case !now.CreatedAt.Equal(was.CreatedAt) || now.From != "" || now.AWSProfile != "":
			other = append(other, n) // the same name, but not the key that was copied
		case now.LastRotated().Equal(was.LastRotated()):
			drop = append(drop, n)
		case now.LastRotated().After(was.LastRotated()):
			outdated = append(outdated, n)
		default:
			newer = append(newer, n)
		}
	}
	_, terr := runner.LookPath("tokenward", config.ShimDir())
	onPath := false
	for _, p := range pathDirs() {
		onPath = onPath || p == physical(filepath.Join(dir, "shims"))
	}
	_, derr := os.Stat(dir)
	switch {
	case oldErr != nil:
		d.warn(id, title, "its list of keys can't be read, so ocluso can't tell whether everything was copied",
			"make sure every key you need is in: ocluso list. Keep "+d.path(dir)+" until then")
	case len(copyOver) > 0:
		d.warn(id, title, "not copied to ocluso yet: "+shorten(copyOver, 4), "ocluso migrate --from-tokenward")
	case len(newer) > 0:
		d.warn(id, title, "tokenward has a newer value than ocluso for "+shorten(newer, 4),
			"put the key you use now into ocluso: ocluso rotate "+newer[0])
	case (merr == nil || len(marked) > 0) && terr == nil:
		d.warn(id, title, "it is still connected to your shell and agents", "tokenward teardown, then open a new terminal")
	case len(marked) > 0:
		d.warn(id, title, "its lines are still in "+strings.Join(marked, ", "), "delete the lines from \">>> tokenward >>>\" to \"<<< tokenward <<<\" there, then open a new terminal")
	case len(drop) > 0:
		d.warn(id, title, "old copies are still in the keychain: "+shorten(drop, 4), "ocluso migrate --from-tokenward --remove-old")
	case len(outdated) > 0:
		d.warn(id, title, "values you have replaced since are still in the keychain: "+shorten(outdated, 4), d.forget(outdated))
	case onPath && d.shell:
		d.warn(id, title, "this terminal still looks for commands in its folder", "open a new terminal")
	case len(other) > 0:
		d.ok(id, title, "tokenward still keeps its own "+shorten(other, 4)+", which is not the same key as the one in ocluso")
	case derr == nil:
		d.ok(id, title, "only its folder, "+tilde(dir)+", which ocluso does not use")
	default:
		d.ok(id, title, "none")
	}
}

// forget is the command that deletes old values from the OS keychain.
func (d *doctor) forget(names []string) string {
	var out []string
	for _, n := range names {
		if keyring.ValidateName(n) != nil {
			continue
		}
		if keyring.PlatformDefault() == "secret-service" {
			out = append(out, "secret-tool clear service "+keyring.LegacyService+" account "+n)
		} else {
			out = append(out, "security delete-generic-password -s "+keyring.LegacyService+" -a "+n+" >/dev/null")
		}
	}
	return strings.Join(out, " && ")
}

// broker checks the installed broker, if there is one: that it answers and
// runs this ocluso. An update of ocluso doesn't reach it.
func (d *doctor) broker() {
	const id, title = "broker", "The broker"
	src := installedBroker()
	if src == nil {
		return
	}
	rep, err := src.src.Status()
	switch {
	case err != nil:
		d.fail(id, title, "it is installed but did not answer: "+err.Error(), "sudo launchctl kickstart -k system/com.ocluso.broker   ("+vaultFix("again")+")")
	case staleBroker(rep.Version) != "":
		d.warn(id, title, "it runs ocluso "+orUnknown(rep.Version)+", not "+Version, vaultFix("update"))
	default:
		d.ok(id, title, fmt.Sprintf("installed, runs ocluso %s, holds %d key(s)", rep.Version, held(rep.Tokens)))
	}
}

func orUnknown(v string) string {
	if v == "" {
		return "from before it reported its version"
	}
	return v
}

func held(hs []broker.Held) (n int) {
	for _, h := range hs {
		if h.Stored {
			n++
		}
	}
	return n
}
