package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/DeeAjayi/ocluso/internal/audit"
	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/dotenv"
	"github.com/DeeAjayi/ocluso/internal/project"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// place is one folder that uses a token. Folder "" stands for uses whose
// folder isn't known, such as an MCP server set up in a file ocluso can't find.
type place struct {
	Folder   string     `json:"folder"`
	Exists   bool       `json:"exists"`
	Commands []string   `json:"commands"`
	Uses     int        `json:"uses"`
	Last     *time.Time `json:"last"`
	Agents   []string   `json:"agents"`
	Declared []string   `json:"declared"`              // ocluso.toml | use | env | mcp
	Servers  []string   `json:"mcp_servers,omitempty"` // "github (Cursor)"
	// Evidence says how ocluso knows: "declared" (a file or a choice says the
	// folder needs the key) and "seen" (the log has it handed out there).
	Evidence []string `json:"evidence"`
	Stale    bool     `json:"stale,omitempty"` // seen, but not for staleAfter
	Repo     string   `json:"repo,omitempty"`  // the repository's address, the same on every computer: github.com/owner/name

	commands, agents, declared, servers map[string]bool
}

// roots maps folders to the repository they belong to.
type roots struct {
	cache map[string]string
	ids   map[[2]uint64]string
}

func gone(dir string) bool {
	_, err := os.Stat(dir)
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// of returns the repository containing dir (the main one for a worktree), or
// dir itself. dir may no longer exist.
// elsewhere returns the folders whose project is not a folder above them, such
// as a git worktree outside its repository, with that project. The app groups
// activity by project from it.
func (r *roots) elsewhere() map[string]string {
	out := map[string]string{}
	for dir, root := range r.cache {
		if root == "" || dir == root || strings.HasPrefix(dir, root+"/") {
			continue
		}
		if real := physical(dir); real != root && !strings.HasPrefix(real, root+"/") { // not just /tmp for /private/tmp
			out[dir] = root
		}
	}
	return out
}

func (r *roots) of(dir string) string {
	if !filepath.IsAbs(dir) {
		return ""
	}
	if c, ok := r.cache[dir]; ok {
		return c
	}
	real := filepath.Clean(dir)
	for d, rest := real, ""; ; d, rest = filepath.Dir(d), filepath.Join(filepath.Base(d), rest) {
		if p, err := filepath.EvalSymlinks(d); err == nil {
			real = filepath.Join(p, rest)
			break
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	root := repoRoot(real)
	if gone(root) && !gone(real) { // a worktree whose main repository was moved or deleted
		root = real
		for d := real; d != filepath.Dir(d); d = filepath.Dir(d) {
			if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
				root = d
				break
			}
		}
	}
	// "Api" and "api" can be the same folder.
	if fi, err := os.Stat(root); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			id := [2]uint64{uint64(st.Dev), uint64(st.Ino)}
			if first, ok := r.ids[id]; ok {
				root = first
			}
			r.ids[id] = root
		}
	}
	r.cache[dir] = root
	return root
}

// uses is what ocluso knows about where tokens are used.
type uses struct {
	now     time.Time
	since   *time.Time
	places  map[string]map[string]*place // token -> folder
	folders map[string]bool              // every folder seen, whatever it used
	roots   *roots
	hosts   map[string]map[string]*hostView // token -> host, for keys with --record-hosts
}

// hostView is a host that commands connected to while they had a key: how often, since when, by what and whom.
type hostView struct {
	Host     string    `json:"host"`
	Uses     int       `json:"uses"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Commands []string  `json:"commands"`
	Actors   []string  `json:"actors"` // human, or the agent
}

// sentTo returns the hosts token's commands connected to, the most used first.
func (u *uses) sentTo(token string) []hostView {
	out := []hostView{}
	for _, h := range u.hosts[token] {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Uses != out[j].Uses {
			return out[i].Uses > out[j].Uses
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func (u *uses) at(token, folder string) *place {
	if u.places[token] == nil {
		u.places[token] = map[string]*place{}
	}
	p := u.places[token][folder]
	if p == nil {
		p = &place{Folder: folder, commands: map[string]bool{}, agents: map[string]bool{}, declared: map[string]bool{}, servers: map[string]bool{}}
		u.places[token][folder] = p
	}
	return p
}

// programOf names the program a logged command started, or "".
func programOf(command string) string {
	for strings.HasPrefix(command, "cd ") { // agents often write: cd DIR && CMD
		_, rest, ok := strings.Cut(command, "&&")
		if !ok {
			break
		}
		command = strings.TrimSpace(rest)
	}
	for _, w := range strings.Fields(command) {
		if k, _, ok := strings.Cut(w, "="); ok && store.ValidEnvName(k) || w == "env" || w == "sudo" {
			continue
		}
		if b := filepath.Base(strings.Trim(w, `"'`)); store.ValidCommandName(b) {
			return b
		}
		break
	}
	return ""
}

// mcpUse is an approved MCP server that gets stored tokens.
type mcpUse struct {
	folder, label, command string
	tokens                 []string
}

// mcpUses finds the settings file behind each approved server. Only servers
// the user approved count: a project's file is somebody else's text.
func mcpUses(f *store.File, u *uses) []mcpUse {
	configs := setup.MCPConfigs(config.Home())
	for _, d := range keys(u.folders) {
		if d != "" && d != "/" && d != physical(config.Home()) {
			configs = append(configs, setup.ProjectMCPConfigs(d)...)
		}
	}
	var out []mcpUse
	found := map[string]bool{}
	for _, c := range configs {
		entries, _ := setup.ListMCP(c)
		for _, e := range entries {
			s := startOf(f, e)
			if !s.ok || len(s.tokens) == 0 || s.hand && c.Folder != "" {
				continue
			}
			folder := firstNonEmpty(firstNonEmpty(e.For, c.Folder), filepath.Dir(c.Path))
			out = append(out, mcpUse{u.roots.of(folder), displayName(e.Name) + " (" + c.App + ")", mcpLogged(f, s.argv), s.tokens})
			for _, t := range s.tokens {
				found[t] = true
			}
		}
	}
	for _, l := range f.Settings.MCP { // set up in a file ocluso was once pointed at
		var names []string
		for _, n := range placeholders(l) {
			if f.Get(n) != nil && !found[n] {
				names = append(names, n)
			}
		}
		if len(names) > 0 {
			c := l.Argv[0]
			out = append(out, mcpUse{"", firstNonEmpty(programOf(c), "MCP server"), c, names})
		}
	}
	return out
}

// findUses gathers everything. It reads the log and the folders named in
// ocluso's own records; it never searches the disk. If the log can't be read,
// the rest is returned along with the error.
func (a *App) findUses(f *store.File) (*uses, error) {
	u := &uses{now: a.Now(), places: map[string]map[string]*place{}, folders: map[string]bool{}, roots: &roots{map[string]string{}, map[[2]uint64]string{}}, hosts: map[string]map[string]*hostView{}}
	count := func(r pastUse, folder string) {
		p := u.at(r.Token, folder)
		p.Uses += r.Uses
		if t := r.Last; p.Last == nil || t.After(*p.Last) {
			p.Last = &t
		}
		for _, c := range r.Commands {
			p.commands[c] = true
		}
		for _, a := range r.Agents {
			p.agents[printable(a)] = true
		}
	}
	var logErr error
	recent, past, err := readUses()
	if err != nil {
		logErr = fmt.Errorf("cannot read the activity log; if it exists, make it readable: chmod 600 %s", shellQuote(audit.Path()))
	}
	var servers []pastUse
	for _, s := range []*pastUses{past, recent} {
		if t := s.Since; t != nil && (u.since == nil || t.Before(*u.since)) {
			u.since = t
		}
		for _, d := range s.Folders {
			u.folders[u.roots.of(d)] = true
		}
		for _, h := range s.Hosts {
			if f.Get(h.Token) == nil {
				continue
			}
			if u.hosts[h.Token] == nil {
				u.hosts[h.Token] = map[string]*hostView{}
			}
			v := u.hosts[h.Token][h.Host]
			if v == nil {
				v = &hostView{Host: h.Host, First: h.First, Commands: []string{}, Actors: []string{}}
				u.hosts[h.Token][h.Host] = v
			}
			v.Uses += h.Uses
			if h.First.Before(v.First) {
				v.First = h.First
			}
			if h.Last.After(v.Last) {
				v.Last = h.Last
			}
			for _, c := range h.Commands {
				if !slices.Contains(v.Commands, c) {
					v.Commands = append(v.Commands, c)
				}
			}
			for _, x := range h.Actors {
				if !slices.Contains(v.Actors, x) {
					v.Actors = append(v.Actors, x)
				}
			}
		}
		for _, r := range s.Uses {
			switch {
			case f.Get(r.Token) == nil:
			case r.Server != "":
				servers = append(servers, r)
			default:
				count(r, u.roots.of(r.Cwd))
			}
		}
	}
	tr, terr := project.LoadTrust(config.TrustedProjects())
	if terr != nil {
		a.eprintf("ocluso: warning: cannot read the trusted-projects list, so approved %s files are left out\n", project.FileName)
	}
	for path, g := range tr.Projects {
		if filepath.Base(path) != project.FileName {
			continue
		}
		names := g.Tokens
		if dir := filepath.Dir(path); !gone(dir) {
			proj, err := project.Load(path)
			if err != nil || tr.State(proj) != project.TrustOK {
				continue // nothing it asks for is injected
			}
			names = proj.TokenNames()
		}
		folder := u.roots.of(filepath.Dir(path))
		u.folders[folder] = true
		for _, n := range names {
			if t := findToken(f, firstNonEmpty(g.Uses[n], n)); t != nil {
				u.at(t.Name, folder).declared["ocluso.toml"] = true
			}
		}
	}
	for path, g := range tr.EnvFiles {
		refs := g.Refs
		if !gone(filepath.Dir(path)) {
			now, err := dotenv.Refs(path)
			if err != nil || tr.EnvState(&project.EnvFile{Path: path, Refs: now}) != project.TrustOK {
				continue // nothing it asks for is injected
			}
			refs = now
		}
		folder := u.roots.of(filepath.Dir(path))
		u.folders[folder] = true
		for v, n := range refs {
			if t := findToken(f, firstNonEmpty(g.Uses[v], n)); t != nil {
				u.at(t.Name, folder).declared["env"] = true
			}
		}
	}
	for path, g := range tr.Files {
		if !gone(filepath.Dir(path)) && a.fileStateNow(f, tr, path) != project.TrustOK {
			continue
		}
		folder := u.roots.of(filepath.Dir(path))
		u.folders[folder] = true
		for _, n := range g.Names() {
			if t := findToken(f, n); t != nil {
				u.at(t.Name, folder).declared["file"] = true
			}
		}
	}
	for dir, set := range f.Settings.Repos {
		folder := u.roots.of(dir)
		u.folders[folder] = true
		for _, to := range set {
			if f.Get(to) != nil {
				u.at(to, folder).declared["use"] = true
			}
		}
	}
	delete(u.folders, "")
	ms := mcpUses(f, u)
	for _, m := range ms {
		for _, n := range m.tokens {
			p := u.at(n, m.folder)
			p.declared["mcp"] = true
			p.servers[m.label] = true
		}
	}
	for _, r := range servers {
		// The log has the folder the app was in, which says little.
		folder := u.roots.of(r.Cwd)
		for _, m := range ms {
			if m.command == r.Server {
				folder = m.folder
				break
			}
		}
		count(r, folder)
	}
	return u, logErr
}

// of returns the places of one token, most recently used first.
func (u *uses) of(token string) []*place {
	all := u.places[token]
	out := []*place{}
	for _, d := range sortedPlaces(all) {
		p := all[d]
		p.Exists = d != "" && !gone(d)
		if d != "" && !p.Exists { // subfolders of a folder that is gone count as that folder
			into := (*place)(nil)
			for _, o := range out {
				if o.Folder != "" && !o.Exists && strings.HasPrefix(d, o.Folder+"/") {
					into = o
				}
			}
			if into != nil {
				into.add(p)
				continue
			}
		}
		out = append(out, p)
	}
	for _, p := range out {
		p.Commands, p.Agents, p.Declared, p.Servers = keys(p.commands), keys(p.agents), keys(p.declared), keys(p.servers)
		p.Evidence = []string{}
		if len(p.Declared) > 0 {
			p.Evidence = append(p.Evidence, "declared")
		}
		if p.Uses > 0 {
			p.Evidence = append(p.Evidence, "seen")
		}
		p.Stale = p.Last != nil && u.now.Sub(*p.Last) > staleAfter
		if p.Exists {
			p.Repo = repoAddress(p.Folder)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Last, out[j].Last
		return a != nil && (b == nil || a.After(*b))
	})
	return out
}

func sortedPlaces(m map[string]*place) []string {
	set := map[string]bool{}
	for d := range m {
		set[d] = true
	}
	return keys(set)
}

func (p *place) add(o *place) {
	p.Uses += o.Uses
	if p.Last == nil || o.Last != nil && o.Last.After(*p.Last) {
		p.Last = o.Last
	}
	for _, x := range [][2]map[string]bool{{p.commands, o.commands}, {p.agents, o.agents}, {p.declared, o.declared}, {p.servers, o.servers}} {
		for k := range x[1] {
			x[0][k] = true
		}
	}
}

func (p *place) label() string {
	if p.Folder == "" {
		return "(folder not known)"
	}
	return folderLabel(p.Folder)
}

func folderLabel(dir string) string {
	if dir == physical(config.Home()) || dir == config.Home() {
		return "~"
	}
	if r, err := filepath.Rel(physical(config.Home()), dir); err == nil && r != ".." && !strings.HasPrefix(r, "../") {
		return printable("~/" + r)
	}
	return printable(dir)
}

// day says when t was in words: today, yesterday, 5 days ago, 3 Nov 2026.
func day(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	mid := func(x time.Time) time.Time { return time.Date(x.Year(), x.Month(), x.Day(), 12, 0, 0, 0, time.UTC) }
	switch n := int(mid(now).Sub(mid(t)).Hours() / 24); {
	case n <= 0:
		return "today"
	case n == 1:
		return "yesterday"
	case n < 14:
		return fmt.Sprintf("%d days ago", n)
	}
	return t.Format("2 Jan 2006")
}

type whereView struct {
	Name     string     `json:"name"`
	ID       string     `json:"id,omitempty"`
	Version  int        `json:"version"`
	Commands []string   `json:"commands"`
	Places   []*place   `json:"places"`
	Copies   []copyView `json:"copies"`
	Uses     int        `json:"uses"`    // all of them, in every place, as far as the log goes back
	Folders  int        `json:"folders"` // the places that are folders
	Record   bool       `json:"record_hosts"`
	SentTo   []hostView `json:"sent_to"`             // with --record-hosts: the hosts its commands connected to
	Ask      bool       `json:"ask_hosts"`           // --ask-new-hosts: a new host is asked about before a command connects
	MayReach []string   `json:"may_reach,omitempty"` // with it: a host, or "owner:NAME" for a company's own services
}

// total is "used 5,259 times in 143 folders".
func (v whereView) total() string {
	if v.Uses == 0 {
		return "not used yet"
	}
	s := "used " + thousands(v.Uses) + " time"
	if v.Uses != 1 {
		s += "s"
	}
	if v.Folders > 0 {
		s += " in " + plural(v.Folders, "folder")
	}
	return s
}

// thousands writes 5259 as 5,259.
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// copyView is a place outside this computer that has the value too.
type copyView struct {
	Place  string    `json:"place"`
	ByHand bool      `json:"by_hand"` // only the user can update it; else ocluso sends new values there
	At     time.Time `json:"at"`      // when it last had the current value
	Behind bool      `json:"behind"`  // the key was replaced after that
}

func copiesView(t *store.Token) []copyView {
	out := []copyView{}
	for _, c := range t.Copies {
		out = append(out, copyView{printable(c.String()), c.ByHand(), c.At, c.At.Before(t.LastRotated())}) // as t.Old() has it
	}
	return out
}

// cmdWhere shows which folders use each token. Like `log`, agents may run
// it: it holds names, never values.
func (a *App) cmdWhere(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	for _, n := range p.pos {
		if f.Get(n) == nil {
			return noToken(f, n)
		}
	}
	u, err := a.findUses(f)
	if err != nil {
		return err
	}
	views, folders := []whereView{}, map[string]bool{}
	for _, t := range f.Tokens {
		if len(p.pos) > 0 && !contains(p.pos, t.Name) {
			continue
		}
		v := whereView{Name: t.Name, ID: t.ID, Version: t.Ver(), Commands: append([]string{}, t.Commands...), Places: u.of(t.Name), Copies: copiesView(t), Record: t.RecordHosts, SentTo: u.sentTo(t.Name), Ask: t.AskHosts, MayReach: t.Hosts}
		for _, x := range v.Places {
			v.Uses += x.Uses
			if x.Folder != "" {
				v.Folders++
			}
		}
		views = append(views, v)
		for _, x := range v.Places {
			if x.Folder != "" {
				folders[x.Folder] = true
			}
		}
	}
	if p.has("json") {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"since": u.since, "tokens": views, "projects": u.roots.elsewhere()})
	}
	if len(views) == 0 {
		a.printf("No tokens are stored yet. Add one: ocluso add NAME\n")
		return nil
	}
	log := "Nothing is in the activity log yet."
	if u.since != nil {
		log = "The activity log goes back to " + u.since.Local().Format("2 Jan 2006") + "."
	}
	a.printf("%s, %s. %s\n", plural(len(views), "token"), plural(len(folders), "folder"), log)
	for _, v := range views {
		a.printf("\n%s   %s\n", v.Name, v.total())
		tw := tabwriter.NewWriter(a.Stdout, 0, 0, 3, ' ', 0)
		used := map[string]bool{}
		for _, x := range v.Places {
			last, times := "not used yet", "-"
			if x.Last != nil {
				last, times = "last used "+day(*x.Last, a.Now()), plural(x.Uses, "time")
			}
			var notes []string
			if x.Folder != "" && !x.Exists {
				notes = append(notes, "folder moved or deleted")
			}
			if x.Stale {
				notes = append(notes, "not seen for "+plural(int(a.Now().Sub(*x.Last).Hours()/24), "day"))
			}
			for _, d := range x.Declared {
				notes = append(notes, map[string]string{"ocluso.toml": "approved " + project.FileName, "use": "chosen with ocluso use", "env": ".env file", "file": "config file", "mcp": "MCP server " + strings.Join(x.Servers, ", ")}[d])
			}
			for _, c := range x.Commands {
				used[c] = true
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", x.label(), firstNonEmpty(strings.Join(x.Commands, ", "), "-"), last, times, strings.Join(notes, "; "))
		}
		tw.Flush()
		if len(v.SentTo) > 0 {
			var parts []string
			for _, h := range v.SentTo {
				parts = append(parts, h.Host+" "+thousands(h.Uses))
			}
			a.printf("  Connected to %s\n", strings.Join(parts, ", "))
		} else if v.Record {
			a.printf("  Connected to: nothing noted yet; it is noted from now on\n")
		}
		if t := f.Get(v.Name); v.Ask && t != nil {
			a.printf("  Asks before a new host. Without a question: %s\n", firstNonEmpty(strings.Join(mayReachWords(t), ", "), "none yet"))
		}
		if in := copiesOf(f.Get(v.Name)); in != "" {
			a.printf("  Copies in %s\n", in)
		}
		var idle []string
		for _, c := range v.Commands {
			if !used[c] {
				idle = append(idle, c)
			}
		}
		switch {
		case len(idle) > 0:
			a.printf("  Also goes to %s, not used yet\n", strings.Join(idle, ", "))
		case len(v.Places) == 0:
			a.printf("  Not used anywhere yet\n")
		}
	}
	return nil
}

// usedIn names the folders that use a token, for one line of text; "" if none
// are known. It is only a reminder, so problems are ignored.
func (a *App) usedIn(f *store.File, token string) string {
	u, err := a.findUses(f)
	if err != nil {
		return ""
	}
	var names []string
	for _, p := range u.of(token) {
		if p.Folder == "/" { // started by an app or a service: says nothing to the user
			continue
		}
		if p.Exists {
			names = append(names, p.label())
		} else if p.Folder == "" && len(p.Servers) > 0 {
			names = append(names, "an MCP server ("+strings.Join(p.Servers, ", ")+")")
		}
	}
	if n := len(names); n > 4 {
		names = append(names[:3], fmt.Sprintf("%d more", n-3))
	}
	return strings.Join(names, ", ")
}

// noteUsedIn reminds the user, after a rotation, what may hold the old value.
func (a *App) noteUsedIn(f *store.File, token string) {
	if in := a.usedIn(f, token); in != "" {
		a.printf("Used in %s. Restart anything still running there.\n", in)
	}
}
