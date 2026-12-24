package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/commitcheck"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/decoy"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// reportPlace is one kind of place where keys lie in plain text. Keys and
// Items are sure keys only; possible ones are listed apart (see possibleItem).
type reportPlace struct {
	ID    string       `json:"id"`
	Title string       `json:"title"`
	Keys  int          `json:"keys"`
	Items []reportItem `json:"items"`
	Fix   string       `json:"fix,omitempty"`
	// Temporary keys end by themselves. They are listed, but not in the total.
	Temporary bool `json:"temporary,omitempty"`
	all       map[string]bool
	order     int
	maybe     []reportMaybe // possible keys, until reportPlaces has seen everything
	possible  []possibleItem
}

type reportItem struct {
	Where string   `json:"where"`
	Names []string `json:"names,omitempty"` // variable names, never values
	Keys  int      `json:"keys"`
	Note  string   `json:"note,omitempty"` // shown in place of the names
	// Other users of this computer can read it, and the command that stops that.
	OthersCanRead bool   `json:"others_can_read,omitempty"`
	KeepOut       string `json:"keep_out,omitempty"`
	Fix           string `json:"fix,omitempty"` // for this one, when the place's fix does not do
	// FixCommand is the runnable part of Fix, if it has one: what the app
	// offers to copy. Fix stays the words.
	FixCommand string `json:"fix_command,omitempty"`
	// Kubernetes only: kubectl itself reads this file, or it is a copy that
	// nothing uses.
	KubectlReads *bool `json:"kubectl_reads,omitempty"`
	vals         map[string]bool
}

// reportMaybe is a possible key: where, under what name and why.
type reportMaybe struct{ where, name, value, why string }

// possibleItem is a file or setting with possible keys in it. They are not in
// "total" or a place's "keys": those mean sure keys, as they always did.
type possibleItem struct {
	Place string   `json:"place"`
	Where string   `json:"where"`
	Names []string `json:"names,omitempty"`
	Keys  int      `json:"keys"`
	Why   string   `json:"why"`
	vals  map[string]bool
}

// add lists one file, if a sure key is in it. What it returns may be filled in
// further until the next add.
func (p *reportPlace) add(where string, names []string, values ...string) *reportItem {
	if m := decoy.Known(); !m.Empty() { // ocluso's own decoys are not keys in plain text
		var ns, vs []string
		for i, v := range values {
			if m.Is(v) {
				continue
			}
			vs = append(vs, v)
			if len(names) == len(values) {
				ns = append(ns, names[i])
			}
		}
		if len(names) == len(values) {
			names = ns
		}
		values = vs
	}
	set := map[string]bool{}
	for _, v := range values {
		set[v], p.all[v] = true, true
	}
	p.Keys = len(p.all)
	if len(set) == 0 {
		return &reportItem{}
	}
	p.Items = append(p.Items, reportItem{Where: where, Names: names, Keys: len(set), vals: set})
	return &p.Items[len(p.Items)-1]
}

// addKeys records keys of which some may be only possible: possible[i] says
// why values[i] is, or is "" if it is sure. names is one per value, or nil.
func (p *reportPlace) addKeys(where string, names, values, possible []string) {
	var ns, vs []string
	for i, v := range values {
		name := ""
		if len(names) == len(values) {
			name = names[i]
		}
		if possible[i] != "" {
			if !decoy.Known().Is(v) {
				p.maybe = append(p.maybe, reportMaybe{where, name, v, possible[i]})
			}
			continue
		}
		vs = append(vs, v)
		if name != "" && !contains(ns, name) {
			ns = append(ns, name)
		}
	}
	p.add(where, ns, vs...)
}

// settle decides the possible keys once all places are known. One that is
// sure elsewhere, or is a stored key's value, is sure here too.
func (m reportPlaces) settle(sure func(v string) bool) {
	all := map[string]bool{}
	for _, x := range m {
		for v := range x.all {
			all[v] = true
		}
	}
	for _, x := range m.list() {
		at := map[[2]string]int{}
		for _, k := range x.maybe {
			if all[k.value] || sure(k.value) {
				x.upgrade(k)
				continue
			}
			i, ok := at[[2]string{k.where, k.why}]
			if !ok {
				i = len(x.possible)
				at[[2]string{k.where, k.why}] = i
				x.possible = append(x.possible, possibleItem{Place: x.ID, Where: k.where, Why: k.why, vals: map[string]bool{}})
			}
			it := &x.possible[i]
			if k.name != "" && !contains(it.Names, k.name) {
				it.Names = append(it.Names, k.name)
			}
			it.vals[k.value] = true
			it.Keys = len(it.vals)
		}
		x.maybe = nil
	}
}

// possible lists the possible keys of all places, and counts them.
func (m reportPlaces) possible() (items []possibleItem, keys int) {
	items = []possibleItem{}
	seen := map[string]bool{}
	for _, x := range m.list() {
		for _, it := range x.possible {
			items = append(items, it)
			for v := range it.vals {
				seen[v] = true
			}
		}
	}
	return items, len(seen)
}

// upgrade counts a possible key as a sure one.
func (p *reportPlace) upgrade(k reportMaybe) {
	p.all[k.value] = true
	p.Keys = len(p.all)
	for i := range p.Items {
		if it := &p.Items[i]; it.Where == k.where {
			if k.name != "" && !contains(it.Names, k.name) {
				it.Names = append(it.Names, k.name)
			}
			it.vals[k.value] = true
			it.Keys = len(it.vals)
			return
		}
	}
	var names []string
	if k.name != "" {
		names = []string{k.name}
	}
	p.Items = append(p.Items, reportItem{Where: k.where, Names: names, Keys: 1, vals: map[string]bool{k.value: true}})
}

// Other programs' own files. Each pattern's group is the secret.
var ownFiles = []struct {
	path, name string
	re         *regexp.Regexp
}{
	{".npmrc", "npm", regexp.MustCompile(`(?m)^[^#;\n]*_(?:authToken|password|auth)\s*=\s*"?([^\s"$]{8,})`)},
	{".git-credentials", "git", regexp.MustCompile(`(?m)^https?://[^:/\s]*:([^@\s]{6,})@`)},
	{".netrc", "netrc", regexp.MustCompile(`\bpassword\s+(\S{6,})`)},
	{".pypirc", "PyPI", regexp.MustCompile(`(?m)^\s*password\s*[=:]\s*(\S{6,})`)},
	{".docker/config.json", "Docker", regexp.MustCompile(`"auth"\s*:\s*"([^"]{8,})"`)},
	{".config/gh/hosts.yml", "GitHub CLI", regexp.MustCompile(`oauth_token:\s*(\S{16,})`)},
	{".kube/config", "Kubernetes", kubePlain},
}

// readPlain reads a regular file of reasonable size without ever blocking.
func readPlain(path string, limit int64) []byte {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil
	}
	b := make([]byte, fi.Size())
	n, _ := io.ReadFull(f, b)
	return b[:n]
}

type looseKey struct {
	file, value string
	line        int
}

// looseKeys finds keys in shell startup files that no export sets: in a
// function, an alias or a command's argument. They are never moved, because
// only the user knows what that line is for.
func looseKeys(home string) (out []looseKey) {
	known := map[string]bool{}
	for _, x := range rcscan.Scan(home) {
		known[x.File+"\x00"+x.Value] = x.Value != ""
	}
	finder := commitcheck.NewFinder(nil)
	for _, file := range rcscan.Files(home) {
		for i, l := range strings.Split(string(readPlain(file, 4<<20)), "\n") {
			for _, v := range finder.Keys([]byte(l)) {
				if !known[file+"\x00"+v] {
					out = append(out, looseKey{file, v, i + 1})
				}
			}
		}
	}
	return out
}

// cmdReport answers "what could any program I start read right now?". It
// changes nothing, stores nothing and works before any setup.
func (a *App) cmdReport(in []string) error {
	// A list of where the keys lie is the last thing to hand an agent.
	if err := a.refuseAgent("the report"); err != nil {
		return err
	}
	p, err := parse(in, []spec{{"json", "", kBool}, {"share", "", kBool}, {"summary", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso report [--json | --share | --summary [--json]]")
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	if p.has("summary") {
		return a.reportSummary(f, p.has("json"))
	}
	places, total, looked, _ := a.reportPlaces(f, false)
	sh, term, mcp, own, aws := places["shell_files"], places["terminal"], places["mcp"], places["programs"], places["aws"]
	n, temporary := 0, 0
	for _, x := range places.list() {
		if x.Keys > 0 && !x.Temporary {
			n++
		}
		if x.Temporary {
			temporary += x.Keys
		}
	}
	possible, maybe := places.possible()
	held := a.runningCount(f)
	unrep, oldOpen := unreplaced(f)
	if p.has("json") {
		short := shortCandidates(f)
		if short == nil {
			short = []shortOffer{}
		}
		// total, places and their keys count sure keys only; possible ones are apart.
		return json.NewEncoder(a.Stdout).Encode(map[string]any{"total": total, "places": places.list(), "folders_looked_in": looked, "removed_keys": removedKeys(f), "keys_to_replace": unrep, "old_keys_not_ended": oldOpen,
			"possible_keys": maybe, "possible": possible, "could_be_short_lived": short, "running_not_from_ocluso": held})
	}
	if p.has("share") { // safe to post: no names, no paths
		a.printf("%s\n", shareLine(removedKeys(f), total))
		return nil
	}
	switch {
	case total == 0 && temporary > 0:
		a.printf("No keys that last found in plain text.\n")
	case total == 0 && maybe > 0:
		a.printf("No sure keys found in plain text.\n")
	case total == 0:
		a.printf("No keys found in plain text.\n")
	default:
		a.printf("%s in plain text, in %s.\nAny program you start can read them: an npm package, an editor extension, an AI agent.\n", plural(total, "key"), plural(n, "place"))
	}
	for _, x := range places.list() {
		if x.Keys == 0 {
			continue
		}
		a.printf("\n%s: %d\n", x.Title, x.Keys)
		for i, it := range x.Items {
			if i == 8 {
				a.printf("  and %d more\n", len(x.Items)-i)
				break
			}
			what := strings.Join(it.Names, ", ")
			if what == "" {
				what = plural(it.Keys, "key")
			}
			if it.Note != "" {
				what = it.Note
			}
			a.printf("  %-28s %s\n", it.Where, shortenText(what, 90))
			if it.OthersCanRead {
				a.printf("    Other users of this computer can read it. Keep them out: %s\n", it.KeepOut)
			}
			if it.Fix != "" {
				a.printf("    Fix: %s\n", it.Fix)
			}
		}
		if x.Fix != "" && x.Fix != "ocluso" {
			a.printf("  Fix: %s\n", x.Fix)
		}
	}
	if maybe > 0 {
		a.printf("\nPossible keys: %d (not counted)\n", maybe)
		for i, it := range possible {
			if i == 8 {
				a.printf("  and %d more\n", len(possible)-i)
				break
			}
			what := strings.Join(it.Names, ", ")
			if what == "" {
				what = plural(it.Keys, "value")
			}
			a.printf("  %-28s %s (%s)\n", it.Where, shortenText(what, 70), it.Why)
		}
		a.printf("  ocluso can't tell from their value. If one is a real key, keep it in ocluso all the same: ocluso add NAME\n")
	}
	if sh.Keys+term.Keys+mcp.Keys > 0 {
		a.printf("\nMove most of them in one go (it shows a plan first): ocluso\n")
	}
	if own.Keys+aws.Keys > 0 {
		a.printf("\nOcluso can take over the logins of gh, npm, aws, docker and terraform, and says what to do about others, such as az and the logins of AI tools: ocluso logins. For the rest, sign in again with their own keychain option.\n")
	}
	if short := shortCandidates(f); len(short) > 0 {
		a.printf("\nCould be short-lived: commands would get keys that end within the hour, made from these. The key they are made from then asks for Touch ID, once an hour:\n")
		for _, o := range short {
			a.printf("  %-28s %s\n", o.Name, o.Command)
		}
	}
	if held > 0 {
		a.printf("\nPrograms and containers holding keys ocluso didn't give them: %d. Which, and how to fix each: ocluso running\n", held)
	}
	if n := removedKeys(f); n > 0 {
		a.printf("\nTaken out of plain-text files with ocluso since %s: %s.\n", f.Settings.Removed.Since.Local().Format("2 Jan 2006"), plural(n, "key"))
	}
	if unrep+oldOpen > 0 {
		a.printf("%s\n", unreplacedLine(unrep, oldOpen))
	}
	a.printf("\nLooked at your shell files and history, this terminal, running programs and containers (names only), MCP settings, Claude Code's saved commands, known sign-in files, the small files in ~/.aws and %s.\n"+
		"Not the whole disk, and nothing was changed, stored or sent. Keys in the keychain are safer, not out of reach:\n"+
		"a determined program running as you can still ask for them. Has an AI agent seen one already? ocluso seen\n", plural(looked, "project folder"))
	return nil
}

func shortenText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

type reportPlaces map[string]*reportPlace

func (m reportPlaces) list() []*reportPlace {
	out := make([]*reportPlace, len(m))
	for _, x := range m {
		out[x.order] = x
	}
	return out
}

// asksFirst reports whether macOS would show the user a question when a
// program without permission looks into dir.
func asksFirst(home, dir string) bool {
	for _, d := range []string{"Desktop", "Documents", "Downloads", "Library"} {
		p := filepath.Join(physical(home), d)
		if dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	return strings.HasPrefix(dir, "/Volumes/")
}

// reportPlaces looks everywhere. unattended is for a company's device
// management: nothing may ask the user anything, and there is no terminal.
func (a *App) reportPlaces(f *store.File, unattended bool) (places reportPlaces, total, looked, skipped int) {
	home := config.Home()
	places = reportPlaces{}
	place := func(id, title, fix string) *reportPlace {
		x := &reportPlace{ID: id, Title: title, Fix: fix, Items: []reportItem{}, all: map[string]bool{}}
		x.order = len(places)
		places[id] = x
		return x
	}

	sh := place("shell_files", "Shell files", "ocluso")
	term := place("terminal", "This terminal, and everything started from it", "ocluso")
	byFile := map[string][3][]string{} // names, values, why each is only possible
	var order []string
	for _, x := range rcscan.Scan(home) {
		if x.Kind != "literal" {
			continue
		}
		e, ok := byFile[x.File]
		if !ok {
			order = append(order, x.File)
		}
		byFile[x.File] = [3][]string{append(e[0], x.Name), append(e[1], x.Value), append(e[2], x.Possible)}
	}
	for _, k := range looseKeys(home) {
		e, ok := byFile[k.file]
		if !ok {
			order = append(order, k.file)
		}
		byFile[k.file] = [3][]string{append(e[0], fmt.Sprintf("line %d", k.line)), append(e[1], k.value), append(e[2], "")}
	}
	for _, file := range order {
		sh.addKeys(tilde(file), byFile[file][0], byFile[file][1], byFile[file][2])
	}
	var names, values, maybe []string
	if os.Getenv("OCLUSO_ACTIVE") == "" && !unattended {
		for _, e := range os.Environ() {
			k, v, _ := strings.Cut(e, "=")
			if why, ok := rcscan.Key(k, v); ok {
				names, values, maybe = append(names, k), append(values, v), append(maybe, why)
			}
		}
	}
	term.addKeys("variables", names, values, maybe)

	finder := commitcheck.NewFinder(nil)
	hist := place("history", "Shell history", "ocluso cleanup, for keys stored in ocluso")
	for _, file := range rcscan.HistoryFiles(home) {
		fh, err := os.Open(file)
		if err != nil {
			continue
		}
		var found []string
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		for sc.Scan() {
			found = append(found, finder.Keys(sc.Bytes())...)
		}
		fh.Close()
		hist.add(tilde(file), nil, found...)
	}

	env := place("env_files", "Projects' .env files", "ocluso convert, in each folder")
	folders := map[string]bool{}
	if !unattended {
		folders[physical(".")] = true
	}
	if unattended { // findUses looks into every folder to find its repository
		_ = audit.Each(func(e audit.Entry) { folders[filepath.Clean(e.Cwd)] = filepath.IsAbs(e.Cwd) })
		if tr, err := project.LoadTrust(config.TrustedProjects()); err == nil {
			for path := range tr.EnvFiles {
				folders[filepath.Dir(path)] = true
			}
		}
		delete(folders, ".")
	} else if u, err := a.findUses(f); err == nil || u != nil {
		for d := range u.folders {
			folders[d] = true
		}
	}
	for _, d := range setup.ClaudeFolders(home) {
		folders[d] = true
	}
	conf := place("config_files", "Projects' other config files (tfvars, .npmrc, .yarnrc.yml, compose)", "ocluso convert FILE")
	tr, _ := project.LoadTrust(config.TrustedProjects())
	done := map[string]bool{}
	var lookedIn []string
	for _, d := range keys(folders) {
		if d == "" || unattended && asksFirst(home, d) || !unattended && gone(d) {
			if d != "" && unattended {
				skipped++
			}
			continue
		}
		if unattended && gone(d) {
			continue
		}
		looked++
		lookedIn = append(lookedIn, d)
		for _, file := range envFilesListed(d) {
			v, err := a.viewDotenv(f, tr, file)
			if err != nil || v.file == nil || done[v.File] {
				continue
			}
			done[v.File] = true
			var ns, vs, ps []string
			byLine := map[int]*dotenv.Entry{}
			for i := range v.file.Entries {
				byLine[v.file.Entries[i].Line] = &v.file.Entries[i]
			}
			for _, x := range v.Plain {
				if e := byLine[x.Line]; x.Reason == "" && e != nil {
					ns, vs, ps = append(ns, x.Var), append(vs, e.Value), append(ps, x.Possible)
				}
			}
			env.addKeys(printable(tilde(v.File)), ns, vs, ps)
		}
		for _, file := range configFilesAt(d) {
			doc, err := a.loadConfig(file)
			if err != nil || tr == nil || done[doc.path] || filepath.Dir(doc.path) == physical(home) { // those are below
				continue
			}
			done[doc.path] = true
			var ns, vs, ps []string
			// With no stored values to compare with, nothing can ask the user anything.
			for _, c := range a.planConfig(f, tr, &convertStore{a: a, names: map[string]string{}, planned: map[string]bool{}}, doc, nil, map[string]bool{}).Changes {
				if c.plain != "" {
					ns, vs, ps = append(ns, c.Var), append(vs, c.plain), append(ps, c.possible)
				}
			}
			conf.addKeys(printable(tilde(doc.path)), ns, vs, ps)
		}
	}

	saved := place("saved_commands", "Commands Claude Code saved when you chose \"don't ask again\"", "ocluso cleanup")
	for _, file := range setup.SavedCommandFiles(home, lookedIn) {
		src, err := readShown(file)
		if err != nil {
			continue
		}
		cmds, _ := savedKeys(src, finder)
		sure, maybe := splitSaved(cmds)
		var vs []string
		for _, c := range sure {
			vs = append(vs, c.values...)
		}
		where := printable(finder.Mask(tilde(file)))
		saved.add(where, savedNames(sure), vs...)
		var ns, ms, ps []string
		for _, c := range maybe {
			for i, v := range c.values {
				ns = append(ns, savedNames([]savedCmd{{Line: c.Line, Keys: c.labels[i : i+1]}})[0])
				ms, ps = append(ms, v), append(ps, c.possible[i])
			}
		}
		saved.addKeys(where, ns, ms, ps)
	}

	mcp := place("mcp", "MCP server settings", "ocluso")
	// A project's own MCP settings (.mcp.json, .cursor/mcp.json...) count too, as
	// `ocluso integrations` and the app's Clean up count them.
	mcpFiles, mcpSeen := setup.MCPFiles(home), map[string]bool{}
	for _, d := range lookedIn {
		if physical(d) == physical(home) {
			continue
		}
		for _, c := range setup.ProjectMCPConfigs(d) {
			mcpFiles = append(mcpFiles, c.Path)
		}
	}
	for _, file := range mcpFiles {
		if real := physical(file); mcpSeen[real] {
			continue
		} else {
			mcpSeen[real] = true
		}
		servers, _ := setup.ScanMCP(file)
		var ns, vs, ps []string
		for _, s := range servers {
			for _, k := range s.Keys {
				ns, vs, ps = append(ns, printable(s.Name)+": "+printable(k.Name)), append(vs, k.Value), append(ps, k.Possible)
			}
		}
		mcp.addKeys(tilde(file), ns, vs, ps)
	}

	own := place("programs", "Other programs' own sign-in files", "")
	// kubectl knows best which logins its files hold. It is not started for a
	// company's summary, which may run as another user.
	kubeRead := false
	kube := place("kubernetes", "Kubernetes logins", "ocluso kube move")
	var used []*kubeFile
	if !unattended {
		files := kubeFiles()
		used = files
		kubeRead = len(files) > 0
		for _, k := range files {
			kubeRead = kubeRead && k.err == nil
		}
		if kubeRead {
			users := a.kubeUsers(files)
			for _, k := range files {
				var ns, vs []string
				for _, u := range users {
					if u.f == k && len(u.plain) > 0 {
						ns, vs = append(ns, printable(u.User)), append(vs, u.plain...)
					}
				}
				if it := kube.add(printable(tilde(k.path)), ns, vs...); it.Keys > 0 {
					it.KubectlReads = ptr(true)
					if othersCanRead(k.real) {
						it.OthersCanRead, it.KeepOut = true, "chmod 600 "+shellPath(k.path)
					}
				}
			}
		}
	}
	if !kubeRead { // ~/.kube/config is counted below, then
		used = append(used, &kubeFile{real: realPath(filepath.Join(home, ".kube", "config"))})
	}
	// Copies kubectl does not use: they are not moved, only named.
	for _, o := range a.kubeOthers(used, !unattended) {
		n := len(kube.Items)
		kube.add(printable(tilde(o.File)), o.Users, o.values...)
		if len(kube.Items) > n {
			it := &kube.Items[n]
			it.Note = plural(o.Logins, "login") + ", not used by kubectl"
			it.KubectlReads = ptr(false)
			it.FixCommand = printable("rm " + anywhere(o.File))
			it.Fix = "If it is an old copy, delete it: " + it.FixCommand
			if o.OthersCanRead {
				it.OthersCanRead, it.KeepOut = true, "chmod 600 "+shellPath(o.File)
			}
		}
	}
	for _, x := range ownFiles {
		var vs []string
		if x.path == ".kube/config" && kubeRead {
			continue
		}
		for _, m := range x.re.FindAllSubmatch(readPlain(filepath.Join(home, x.path), 4<<20), -1) {
			vs = append(vs, string(m[1]))
		}
		own.add("~/"+x.path, []string{x.name}, vs...)
	}
	for _, l := range aiLogins() {
		own.add(printable(tilde(l.path)), []string{l.name}, l.values()...)
	}
	signIns, secrets := azureSignIns(), []string(nil)
	for _, p := range azureSecrets() {
		secrets = append(secrets, p.Secret)
	}
	for i, x := range []struct {
		what   string
		values []string
	}{
		{"Azure, " + plural(len(signIns), "sign-in"), signIns},
		{"Azure, " + plural(len(secrets), "service principal") + " with a secret", secrets},
		{"Azure, left over from az before 2.30", azureLeftOver()},
	} {
		file := azureFiles()[i]
		if it := own.add(printable(tilde(file)), []string{x.what}, x.values...); it.Keys > 0 && othersCanRead(file) {
			it.OthersCanRead, it.KeepOut = true, "chmod 600 "+shellPath(file)
		}
	}
	a.reportAWS(home, place("aws", "AWS keys in ~/.aws", ""), place("aws_temporary", "Temporary AWS keys, which end by themselves", ""))

	_, _, _, _, _ = sh, term, hist, mcp, own
	places.settle(a.reportStored(f, unattended))
	all := map[string]bool{}
	for _, x := range places {
		for v := range x.all {
			all[v] = !x.Temporary || all[v]
		}
	}
	for v, lasting := range all {
		if !lasting {
			delete(all, v)
		}
	}
	return places, len(all), looked, skipped
}

// reportStored tells a stored key's value. Only stores that never ask are
// read, and none for a company's summary, which may run as another user:
// ocluso's fingerprints of keys behind Touch ID or in another manager say the
// rest.
func (a *App) reportStored(f *store.File, unattended bool) func(v string) bool {
	values := map[string]bool{}
	if !unattended {
		for _, s := range a.quietSecrets(f, reportWait).secrets {
			values[s.Value] = true
		}
	}
	return func(v string) bool { return values[v] || knownValue(f, v) }
}

// reportWait is how long the report waits for the keychain.
const reportWait = 3 * time.Second

// reportSummary is what a company may collect: numbers only. No value, key
// name, file, folder, command, user or computer name is in it.
func (a *App) reportSummary(f *store.File, asJSON bool) error {
	places, total, looked, skipped := a.reportPlaces(f, true)
	_, maybe := places.possible()
	by := map[string]int{}
	for id, x := range places {
		if id != "terminal" {
			by[id] = x.Keys
		}
	}
	var due, offLimits int
	for _, v := range a.views(f) {
		switch v.Health.Status {
		case "expired", "invalid", "rotation_overdue":
			due++
		}
		if v.AgentDenied {
			offLimits++
		}
	}
	none, _ := parse(nil, setupSpecs, false)
	o, err := a.setupOptions(none)
	if err != nil {
		return err
	}
	agents, guarded := 0, 0
	for _, t := range markHooksOff(setup.Tools(o)) {
		guard, has := false, false // Claude Desktop has no shell to guard
		for _, p := range t.Parts {
			if p.Name == "guard" {
				guard, has = p.OK, true
			}
			has = has || p.Name == "commands" && t.ID != "shell" // runs commands, with a guard or without
		}
		if has && t.Status != "not_installed" {
			agents++
			if guard && t.Status == "connected" {
				guarded++
			}
		}
	}
	unrep, _ := unreplaced(f)
	out := struct {
		Schema    int            `json:"schema"`
		Version   string         `json:"ocluso"`
		At        string         `json:"at"`
		Plain     int            `json:"plain_text_keys"` // sure keys only
		Possible  int            `json:"possible_keys"`   // not in plain_text_keys or places
		Removed   int            `json:"removed_keys"`
		Unrep     int            `json:"keys_to_replace"` // taken out of plain text, and still the same key
		Places    map[string]int `json:"places"`
		Stored    int            `json:"stored_keys"`
		Due       int            `json:"overdue_keys"`
		OffLimits int            `json:"keys_off_limits_to_agents"`
		Agents    int            `json:"ai_agents"`
		Guarded   int            `json:"ai_agents_guarded"`
		Looked    int            `json:"folders_looked_in"`
		Skipped   int            `json:"folders_skipped"`
		Running   int            `json:"running_not_from_ocluso"`
	}{1, Version, a.Now().UTC().Format("2006-01-02T15:04Z"), total, maybe, removedKeys(f), unrep, by, len(f.Tokens), due, offLimits, agents, guarded, looked, skipped, a.runningCount(f)}
	// The person whose computer this is can see that it was asked for.
	a.audit(audit.Entry{Event: "report", Via: "cli", Cwd: "/", Command: "ocluso report --summary", Result: fmt.Sprintf("numbers only: %d in plain text, %d overdue", total, due)})
	if asJSON {
		return json.NewEncoder(a.Stdout).Encode(out)
	}
	a.printf("plain-text keys: %d, taken out so far: %d, overdue keys: %d of %d, AI agents guarded: %d of %d, programs and containers holding keys ocluso didn't give them: %d", out.Plain, out.Removed, out.Due, out.Stored, out.Guarded, out.Agents, out.Running)
	if out.Possible > 0 {
		a.printf(", possible keys (not counted): %d", out.Possible)
	}
	a.printf("\n")
	return nil
}
