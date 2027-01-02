package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/setup"
	"github.com/ocluso/ocluso/internal/store"
)

// usualCommands are the programs that read a variable by themselves.
var usualCommands = map[string][]string{
	"GITHUB_TOKEN": {"gh", "tofu", "terraform", "terragrunt"}, "GH_TOKEN": {"gh"},
	"GITLAB_TOKEN": {"glab", "tofu", "terraform", "terragrunt"},
	"NPM_TOKEN":    {"npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx"}, "NODE_AUTH_TOKEN": {"npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx"},
	"AWS_ACCESS_KEY_ID": {"aws", "tofu", "terraform", "terragrunt"}, "AWS_SECRET_ACCESS_KEY": {"aws", "tofu", "terraform", "terragrunt"}, "AWS_SESSION_TOKEN": {"aws", "tofu", "terraform", "terragrunt"},
	"CLOUDFLARE_API_TOKEN": {"wrangler", "tofu", "terraform", "terragrunt"},
	"DIGITALOCEAN_TOKEN":   {"tofu", "terraform", "terragrunt"}, "DIGITALOCEAN_ACCESS_TOKEN": {"doctl"},
	"HEROKU_API_KEY": {"heroku"}, "VERCEL_TOKEN": {"vercel"}, "NETLIFY_AUTH_TOKEN": {"netlify"},
	"SUPABASE_ACCESS_TOKEN": {"supabase"}, "PULUMI_ACCESS_TOKEN": {"pulumi"}, "STRIPE_API_KEY": {"stripe"},
	"SENTRY_AUTH_TOKEN": {"sentry-cli"}, "SNYK_TOKEN": {"snyk"}, "NEON_API_KEY": {"neonctl"},
	"HF_TOKEN": {"hf", "huggingface-cli"}, "FLY_API_TOKEN": {"fly", "flyctl"}, "VAULT_TOKEN": {"vault"},
	"TAILSCALE_OAUTH_CLIENT_ID": {"tofu", "terraform", "terragrunt", "pulumi"}, "TAILSCALE_OAUTH_CLIENT_SECRET": {"tofu", "terraform", "terragrunt", "pulumi"}, "TAILSCALE_API_KEY": {"tofu", "terraform", "terragrunt", "pulumi"},
	"DD_API_KEY": {"tofu", "terraform", "terragrunt", "pulumi"}, "DD_APP_KEY": {"tofu", "terraform", "terragrunt", "pulumi"},
	"ARM_CLIENT_ID": {"tofu", "terraform", "terragrunt", "pulumi"}, "ARM_CLIENT_SECRET": {"tofu", "terraform", "terragrunt", "pulumi"}, "ARM_TENANT_ID": {"tofu", "terraform", "terragrunt", "pulumi"},
}

type startKey struct {
	rcscan.Finding
	token    string // existing token with this value
	commands []string
	asked    bool // the user said how they will use it
	skip     string
}

// cmdStart is the whole setup behind one question: the keys in shell files,
// in this folder's .env and in MCP settings are stored, the shell and agents
// are connected, the keys are checked and taken out of the files. Running it
// again does only what is left.
func (a *App) cmdStart(in []string) error {
	if err := a.refuseAgent("first-time setup"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"yes", "y", kBool}, {"dry-run", "n", kBool}, {"no-check", "", kBool}, {"json", "", kBool}, {"skip", "", kMulti}, {"for", "", kString}, {"agents-only", "", kBool}}, false)
	if err != nil {
		return err
	}
	if p.has("json") && !p.has("dry-run") {
		return usagef("start --json only previews: add --dry-run")
	}
	if err := refuseKeyName(p.multi("skip")...); err != nil {
		return err
	}
	answers, err := answerFor(p.multi("for"))
	if err != nil {
		return err
	}
	ask := !p.has("yes") && !p.has("dry-run")
	if ask && !a.stdinTTY() {
		return errors.New("start asks a few questions, so run it in a terminal (or preview with --dry-run and run with --yes)")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	stored, err := a.storedValues(f, &cleanupPlan{}, nil)
	if err != nil {
		return err
	}
	ks := a.findStartKeys(f, stored, p.multi("skip"))
	envPlan, notMoved := a.planStartEnv(p.multi("skip"))
	mcpMove, mcpLeft := a.planStartMCP(f, p.multi("skip"))
	notMoved = append(notMoved, mcpLeft...)
	dir, inProject := startDir()
	pdir, _ := projectDir()
	if inProject {
		notMoved = append(notMoved, a.configKeys(f, dir)...)
	}
	for _, k := range looseKeys(config.Home()) {
		notMoved = append(notMoved, fmt.Sprintf("a key in %s:%d, inside a function, alias or command", tilde(k.file), k.line))
	}
	o, err := a.setupOptions(p)
	if err != nil {
		return err
	}
	if p.has("agents-only") {
		if terminalConnected(o) {
			return errors.New(terminalAlready)
		}
		leaveTerminal(&o)
	}
	changes, skipped, err := a.planStartSetup(&o)
	if err != nil {
		return err
	}
	notMoved = append(notMoved, skipped...)
	for _, k := range ks {
		if c, ok := answers[k.Name]; ok && k.skip == "" && len(k.commands) == 0 {
			k.commands, k.asked = c, len(c) == 0
		}
	}

	// What was found, and who will get it.
	found := startRows(ks, envPlan, mcpMove)
	if !p.has("json") && len(found) > 0 {
		a.printf("%s\n\n", a.paint(a.Stdout, bold, fmt.Sprintf("Any program on %s can read %d of your keys.", thisComputer(), countKeys(found))))
		a.printStartRows(found)
	}
	if ask {
		a.askUnlinked(ks)
	}
	linked, left := 0, 0
	answered := map[string]*startKey{}
	for _, k := range ks {
		if prev := answered[k.Name]; prev != nil && k.skip == "" { // the same key in two files: both move, or neither
			k.skip = prev.skip
		}
		if k.skip == "" && len(k.commands) == 0 && !k.asked {
			k.skip = unlinked
		}
		answered[k.Name] = k
	}
	awsTogether(ks) // again, with the answers
	for _, k := range ks {
		if k.skip == "" {
			linked++
		}
	}
	if p.has("json") {
		return startJSON(a.Stdout, f, ks, changes, envPlan, mcpMove, notMoved)
	}
	for _, k := range ks {
		if k.skip == "" {
			continue
		}
		if left++; left == 1 {
			a.printf("\nStays where it is:\n\n")
		}
		a.printf("  %-24s %-16s %s\n", k.Name, fmt.Sprintf("%s:%d", tilde(k.File), k.Line), k.skip)
	}
	rows := startRows(ks, envPlan, mcpMove)
	first := len(f.Tokens) == 0 && ask && a.atTerminal() && !a.offers && !(inProject && a.repoNeeds(pdir))
	defer func() {
		if len(notMoved) > 0 {
			a.printf("\nLeft for you to look at:\n  %s\n", strings.Join(notMoved, "\n  "))
		}
		if inProject && !a.offers && !a.repoNeeds(pdir) {
			if f, err := a.load(); err == nil {
				a.printMissing(f, pdir)
			}
		}
	}()
	if len(rows)+len(changes) == 0 {
		switch {
		case left > 0:
			a.printf("\nNothing to change. The keys above stay in your shell files.\n")
		case first:
			a.printf("Your tools are connected.\n")
		default:
			a.printf("Everything is set up already. Your keys: ocluso list\n")
		}
		if contains(o.Skip, "shell") && !p.has("dry-run") { // --agents-only, with nothing else to do
			if err := a.keepTerminalChoice(o, true); err != nil {
				return err
			}
		}
		if first {
			_, err := a.firstKey(!p.has("no-check"))
			return err
		}
		return nil
	}
	if len(found)+left+len(notMoved) == 0 {
		a.printf("%s\n", a.paint(a.Stdout, bold, "No keys in plain text in your shell files, this folder or MCP settings."))
	}
	kr, err := a.keyring()
	if err != nil {
		return err
	}
	a.printf("\nOcluso will:\n")
	if n := countKeys(rows); n > 0 {
		a.printf("  - move %s into %s, and give each only to what is after its arrow\n", plural(n, "key"), whereNew(f, kr.Description()))
		if linked > 0 {
			a.printf("    (other scripts that read one need `ocluso run`)\n")
		}
	}
	if len(changes) > 0 {
		a.printf("  - connect %s (%s; undo with `ocluso teardown`)\n", strings.Join(a.wantedNames(o), ", "), plural(len(changes), "file"))
	}
	if len(rows) > 0 && !p.has("no-check") {
		a.printf("  - ask each new key's provider whether it works and when it expires\n")
	}
	if envPlan != nil {
		a.printf("  - leave ocluso://NAME in this folder's .env\n")
		if envPlan.Shim != "" && envPlan.refs {
			a.printf("  - let `%s` get those keys by itself, only in folders you approved\n", envPlan.Shim)
		}
	}
	apps := map[string]bool{}
	for _, m := range mcpMove {
		apps[mcpApp(m.file)] = true
	}
	if len(apps) > 0 {
		a.printf("  - start %s through ocluso. Quit %s first\n", plural(len(mcpMove), "MCP server"), strings.Join(keys(apps), " and "))
	}
	if p.has("dry-run") {
		a.printf("\nDry run: nothing was changed.\n")
		return nil
	}
	if ask {
		// Offered where the plan connects the terminal beside an AI tool. With
		// keys leaving the shell files, the terminal does not stay as it is.
		also := ""
		if canLeaveTerminal(o, changes) {
			also = "yes, but leave my terminal as it is"
			if linked > 0 {
				also = "yes, but leave ocluso out of my terminal"
			}
		}
		switch a.confirmPlan(changes, also) {
		case "y":
		case "a":
			if changes, err = a.leaveTerminalOut(&o, changes); err != nil {
				return err
			}
		default:
			return errors.New("aborted; nothing changed")
		}
	}
	a.printf("\n")

	// Store first, then connect, and only then touch the files.
	var names, moved, done []string
	before := map[string]bool{}
	for _, n := range mcpNames(f) {
		before[n] = true
	}
	for _, k := range ks {
		if k.skip != "" || contains(names, k.Name) {
			continue
		}
		moved = append(moved, k.Name)
		done = append(done, firstNonEmpty(k.token, k.Name))
		if k.token == "" {
			t := &store.Token{Name: k.Name, Env: []string{k.Name}, Commands: k.commands, CreatedAt: a.Now().UTC()}
			if _, _, err := a.storeKey(t, k.Value, true, "start"); err != nil {
				return fmt.Errorf("%s: %w (your shell files were not changed)", k.Name, err)
			}
			names = append(names, k.Name)
			continue
		}
		if err := a.update(func(f *store.File) error {
			if t := f.Get(k.token); t != nil {
				for _, c := range k.commands {
					if !contains(t.Commands, c) {
						t.Commands = append(t.Commands, c)
					}
				}
				a.syncShims(f)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	a.kr = nil // reopen: it was built before these tokens existed
	if len(changes) > 0 {
		if err := a.ownChange(nil, func() error { return setup.Apply(o, changes, true) }); err != nil {
			return fmt.Errorf("%w (your keys are stored; your shell files still have them)", err)
		}
		noteVersion()
		a.audit(audit.Entry{Event: "setup", Via: "cli", Result: plural(len(changes), "file") + " changed"})
	}
	if contains(o.Skip, "shell") { // remembered, so that a later setup keeps to it
		if err := a.keepTerminalChoice(o, false); err != nil {
			return fmt.Errorf("%w (your keys are stored; your shell files still have them)", err)
		}
	}
	if err := a.startClean(ks); err != nil {
		a.eprintf("ocluso: warning: %v\n", err)
	}
	// The parts below stand on their own: one failing stops nothing else.
	if envPlan != nil {
		a.kr = nil
		if err := a.applyConvert(envPlan); err != nil {
			a.eprintf("ocluso: warning: %v\n", err)
		}
		for _, cf := range envPlan.Files {
			for _, n := range cf.notes {
				a.printf("%s: %s\n", shown(cf.File), n)
			}
			for _, c := range cf.Changes {
				if cf.Done && c.Action == "store" && c.Token != "" && !contains(names, c.Token) {
					names = append(names, c.Token)
				}
			}
		}
	}
	mcpDone := 0
	if len(mcpMove) > 0 {
		a.kr = nil
		n, err := a.moveStartMCP(mcpMove)
		if err != nil {
			a.eprintf("ocluso: warning: %v\n", err)
		}
		mcpDone = n
	}
	a.kr = nil
	if len(names) > 0 && !p.has("no-check") {
		a.checkQuietly(names)
	}
	if f, err = a.load(); err != nil {
		return err
	}

	// What became of it, the proof, and one next step.
	done = startedNames(f, done, before, envPlan)
	a.printResults(f, done)
	if len(changes) > 0 {
		a.printf("%s Connected %s\n", a.paint(a.Stdout, green, "✓"), strings.Join(a.wantedNames(o), ", "))
	}
	if mcpDone > 0 {
		a.printf("%s %s now started through ocluso. Open %s again; it may ask you to approve the change\n", a.paint(a.Stdout, green, "✓"), plural(mcpDone, "MCP server"), strings.Join(keys(apps), " and "))
	}
	if first && len(f.Tokens) == 0 {
		if _, err := a.firstKey(!p.has("no-check")); err != nil {
			a.eprintf("ocluso: %v\n", err)
		}
	} else {
		a.showMasked(f, done)
	}
	end := a.paint(a.Stdout, bold, "Done.") + " New terminals are ready"
	if contains(o.Skip, "shell") { // chosen just now: what it means, once
		end = a.paint(a.Stdout, bold, "Done.") + "\n" + terminalLeftText(o, moved)
	} else if !terminalConnected(o) && setup.LeftOut(o, "shell") { // chosen earlier
		end = a.paint(a.Stdout, bold, "Done.") + " Your terminal is left as it is: there, start what needs a key with `ocluso run -- COMMAND`.\n"
	} else if line := refreshLine(moved); line != "" && (len(changes) > 0 || len(moved) > 0) {
		end += "; for this one, paste:\n\n  " + line + "\n"
	} else {
		end += ".\n"
	}
	if a.more && len(moved) == 0 {
		a.end = end // not done yet: the project comes next
	} else {
		a.printf("\n%s", end)
	}
	for n, k := range answered {
		if k.skip == "" && len(k.commands) == 0 && n != "" {
			a.printf("\nUse %s: ocluso run -t %s -- COMMAND\n", k.Name, firstNonEmpty(k.token, k.Name))
		}
	}
	if envPlan != nil {
		a.printStart(envPlan)
	}
	if len(done) > 0 {
		a.startLater(f)
	}
	a.removedNow = 0 // said already
	return nil
}

// unlinked is why a key stays when nobody said which program uses it.
const unlinked = "no program is linked to it"

// otherShell names the shell a startup file belongs to if it isn't the
// user's: ocluso only connects the shell in $SHELL.
func otherShell(file string) string {
	base := filepath.Base(file)
	mine := firstNonEmpty(filepath.Base(os.Getenv("SHELL")), "zsh")
	switch {
	case base == ".zshenv":
		return "scripts may rely on .zshenv"
	case strings.HasSuffix(base, ".env") || strings.HasPrefix(base, ".env"):
		return "other programs may read this .env file"
	case strings.HasPrefix(base, ".z") && mine != "zsh", (strings.HasPrefix(base, ".bash") || base == ".profile") && mine != "bash", base == "config.fish":
		return "your shell is " + mine + ", and this file is for another one"
	}
	return ""
}

// findStartKeys decides what can safely be moved. Anything unclear stays: a
// key stored from the wrong line would be used everywhere.
func (a *App) findStartKeys(f *store.File, stored map[string]string, skip []string) []*startKey {
	var out []*startKey
	kr, _ := a.keyring()
	files := rcscan.Files(config.Home())
	for _, x := range rcscan.Scan(config.Home()) {
		k := &startKey{Finding: x}
		out = append(out, k)
		for n, v := range stored {
			if x.Value != "" && v == x.Value && (k.token == "" || n == x.Name) {
				k.token = n
			}
		}
		t := f.Get(k.token)
		for _, c := range usualCommands[x.Name] {
			if _, err := exec.LookPath(c); err == nil {
				k.commands = append(k.commands, c)
			}
		}
		if t != nil {
			for _, c := range t.Commands {
				if !contains(k.commands, c) {
					k.commands = append(k.commands, c)
				}
			}
		}
		file, link := neededBy(x.Name)
		for _, c := range link {
			if !contains(k.commands, c) {
				k.commands = append(k.commands, c)
			}
		}
		nt := &store.Token{Name: x.Name, Env: []string{x.Name}, Commands: k.commands}
		if t != nil {
			c := *t
			c.Commands = k.commands
			nt = &c
		}
		retired, at := f.Retired(x.Value)
		ok, why := rcscan.CanRemove(x, files)
		switch other := otherShell(x.File); {
		case contains(skip, x.Name):
			k.skip = "you chose to leave it"
		case !ok:
			k.skip = why
		case other != "":
			k.skip = other
		case file != "":
			k.skip = printable(tilde(file)) + " takes it from your environment"
		case t == nil && f.Get(x.Name) == nil && kr != nil && orphan(kr, x.Name, x.Value):
			k.skip = "your keychain already holds another value called " + x.Name + " that ocluso has no record of"
		case rcscan.InBlock(x):
			k.skip = "it is set inside a function or condition"
		case validateValue(x.Value) != nil || strings.ContainsAny(x.Value, " \t$\\'\"`;&|<>()"):
			k.skip = "its value uses shell syntax; add it with: ocluso add " + x.Name
		case t != nil && !contains(t.AllNames(), x.Name):
			k.skip = fmt.Sprintf("the same key is stored as %s; to use this name too: ocluso map %s %s", t.Name, t.Name, x.Name)
		case t == nil && retired != nil:
			k.skip = "an old value of " + retired.Name + ", replaced on " + at.Local().Format("2 Jan 2006")
		case t == nil && f.Get(x.Name) != nil && f.Get(x.Name).From != "":
			k.skip = fmt.Sprintf("ocluso already reads %s from %s; remove this line with: ocluso cleanup %s:%d", x.Name, storeLabel(f.Get(x.Name).Store), tilde(x.File), x.Line)
		case t == nil && f.Get(x.Name) != nil:
			k.skip = "ocluso has a different value for it"
		case f.Conflict(nt) != nil:
			k.skip = f.Conflict(nt).Error()
		}
	}
	awsTogether(out)
	return out
}

// awsTogether: AWS keys work as a set. All of them move, or none.
func awsTogether(ks []*startKey) {
	aws, partial := map[string]bool{}, false
	for _, k := range ks {
		if strings.HasPrefix(k.Name, "AWS_") {
			aws[k.Name] = true
			partial = partial || k.skip != ""
		}
	}
	if len(aws) > 0 && (partial || !aws["AWS_ACCESS_KEY_ID"] || !aws["AWS_SECRET_ACCESS_KEY"]) {
		for _, k := range ks {
			if strings.HasPrefix(k.Name, "AWS_") && k.skip == "" {
				k.skip = "the rest of this AWS key can't be moved with it"
			}
		}
	}
}

// askUnlinked asks once about all the keys no known program reads by itself.
func (a *App) askUnlinked(ks []*startKey) {
	var open []*startKey
	var names []string
	for _, k := range ks {
		if k.skip == "" && len(k.commands) == 0 {
			open = append(open, k)
			if !contains(names, k.Name) {
				names = append(names, k.Name)
			}
		}
	}
	if len(open) == 0 {
		return
	}
	a.printf("\nWhich commands use %s?%s\nr = only `ocluso run`, Enter = leave it where it is: ", strings.Join(names, " and "), guessText())
	cmds, run := a.askCommands()
	for _, k := range open {
		k.commands, k.asked = append([]string{}, cmds...), run
	}
}

// askCommands reads program names from the terminal. run means the user will
// use `ocluso run`; neither means leave the key alone.
func (a *App) askCommands() (out []string, run bool) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, false
	}
	defer tty.Close()
	in := bufio.NewReader(tty)
	for {
		line, err := in.ReadString('\n')
		if strings.TrimSpace(line) == "r" && len(out) == 0 {
			return nil, true
		}
		var bad []string
		for _, c := range strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(", \t\r\n", r) }) {
			if _, e := exec.LookPath(c); e != nil || !store.ValidCommandName(c) {
				bad = append(bad, c)
			} else if !contains(out, c) {
				out = append(out, c)
			}
		}
		if len(bad) == 0 || err != nil {
			return out, false
		}
		fmt.Fprintf(tty, "    Not found: %s. Type it again, or Enter to go on without: ", printable(strings.Join(bad, ", ")))
	}
}

// startClean takes the linked keys out of the shell files.
func (a *App) startClean(ks []*startKey) error {
	var refs []string
	for _, k := range ks {
		if k.skip == "" && (len(k.commands) > 0 || k.asked) {
			refs = append(refs, fmt.Sprintf("%s:%d", k.File, k.Line))
		}
	}
	if len(refs) == 0 {
		return nil
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	stored, err := a.storedValues(f, &cleanupPlan{}, nil) // read back: proves each value is safely stored
	if err != nil {
		return err
	}
	// A key this run wrote into another secret manager was read back there
	// when it was written, so its fingerprint is asked instead of the manager.
	for _, k := range ks {
		if k.skip != "" || k.token != "" || k.Value == "" {
			continue
		}
		if t := f.Get(k.Name); t != nil && t.From != "" && f.Seen(t, k.Value) {
			if _, ok := stored[t.Name]; !ok {
				stored[t.Name] = k.Value
			}
		}
	}
	// Setup may have added lines, so find each key again by name and value.
	byKey := map[string]bool{}
	for _, k := range ks {
		if k.skip == "" && (len(k.commands) > 0 || k.asked) {
			byKey[k.File+"\x00"+k.Name+"\x00"+k.Value] = true
		}
	}
	refs = nil
	for _, x := range rcscan.Scan(config.Home()) {
		if byKey[x.File+"\x00"+x.Name+"\x00"+x.Value] {
			refs = append(refs, fmt.Sprintf("%s:%d", x.File, x.Line))
		}
	}
	if len(refs) == 0 {
		return nil
	}
	lines, err := planRC(f, stored, refs)
	if err != nil {
		return err
	}
	for _, l := range lines {
		if l.Action != "remove" {
			a.printf("Left in %s:%d: %s (%s)\n", tilde(l.File), l.Line, l.Name, l.Reason)
		}
	}
	_, err = a.removeRC(lines)
	_, err2 := rcscan.ScrubBackups(config.BackupDir(), config.Home(), rcscan.Scrub{Secrets: stored, Known: true, Ours: func(v string) bool { return hadKey(f, v) }})
	return errors.Join(err, err2)
}

// startLater ends the setup with what can wait.
func (a *App) startLater(f *store.File) {
	a.printf("\nLater: these keys were in plain text, so replace each one (ocluso replace),\nand see whether an AI agent has read one already (ocluso seen).\n")
	if stored, err := a.storedValues(f, &cleanupPlan{}, nil); err == nil {
		if hits, _ := rcscan.ScanHistory(rcscan.HistoryFiles(config.Home()), stored); len(hits) > 0 {
			a.printf("Your shell history also holds some of them: ocluso cleanup\n")
		}
	}
}
