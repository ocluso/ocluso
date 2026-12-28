package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ocluso/ocluso/internal/audit"
	"github.com/ocluso/ocluso/internal/commitcheck"
	"github.com/ocluso/ocluso/internal/config"
	"github.com/ocluso/ocluso/internal/dotenv"
	"github.com/ocluso/ocluso/internal/project"
	"github.com/ocluso/ocluso/internal/rcscan"
	"github.com/ocluso/ocluso/internal/setup"
	"github.com/ocluso/ocluso/internal/store"
)

// The app tells the user when a key appears in plain text. It watches files and
// asks `ocluso _plain FILE...` what is new in those that changed. `_plain` alone
// looks everywhere and says what to watch. Only sure keys are news: possible
// ones (see commitcheck.Possible) are counted apart and never alerted about.
//
// What was there at the first look is not news: Clean up lists it. Remembered
// are places and names, never a value or anything made from one.

// plainSpot is one file, or one program's login, with keys in plain text.
type plainSpot struct {
	Place string   `json:"place"` // shell_files | history | env_files | config_files | saved_commands | mcp | kubernetes | aws | aws_temporary | programs | passwords
	File  string   `json:"file"`
	Names []string `json:"names,omitempty"` // variables, servers, logins
	More  int      `json:"more,omitempty"`  // keys without a name
	// Possible counts the possible keys there too. They are never news.
	Possible int    `json:"possible,omitempty"`
	Fix      string `json:"fix,omitempty"`
	// FixCommand is the runnable part of Fix, if it has one: what the app
	// offers to copy. Fix stays the words.
	FixCommand string `json:"fix_command,omitempty"`
	// Other users of this computer can read it, and the command that stops
	// that, as in report.
	OthersCanRead bool   `json:"others_can_read,omitempty"`
	KeepOut       string `json:"keep_out,omitempty"`
	// Kubernetes only: kubectl itself reads this file, or it is a copy that
	// nothing uses.
	KubectlReads *bool  `json:"kubectl_reads,omitempty"`
	scope        string // the project folder; "" = the user's own files
	added        bool   // a project's file that was written since the last look, and not by git
}

func (p plainSpot) id() string { return p.Place + "|" + p.File }

func ptr[T any](v T) *T { return &v }

type plainState struct {
	Since time.Time `json:"since"` // the first look
	// Scopes were looked at before: places, and project folders.
	Scopes map[string]bool      `json:"scopes"`
	Spots  map[string]plainSpot `json:"spots"`
}

func plainFile() string { return filepath.Join(config.Dir(), "plain.json") }

func loadPlain() *plainState {
	s := &plainState{}
	if b, err := os.ReadFile(plainFile()); err != nil || json.Unmarshal(b, s) != nil {
		s = &plainState{}
	}
	if s.Scopes == nil {
		s.Scopes = map[string]bool{}
	}
	if s.Spots == nil {
		s.Spots = map[string]plainSpot{}
	}
	return s
}

func (s *plainState) save() error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := config.EnsureDir(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(config.Dir(), ".plain-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), plainFile())
}

// learn remembers what a look found and returns what was not there before.
// A file that could not be read, or is gone for now, keeps what is known of it.
func (s *plainState) learn(l *plainLook) (news []plainSpot) {
	for _, sp := range l.spots {
		scope := firstNonEmpty(sp.scope, sp.Place)
		old := s.Spots[sp.id()]
		n := sp
		n.Names, n.More, n.Possible = nil, max(0, sp.More-old.More), 0
		if (len(sp.Names) == 0) != (len(old.Names) == 0) && len(old.Names)+old.More > 0 {
			// Read another way than last time (kubectl came or went): names
			// and a count can't be compared, so only more keys are news.
			n.More = max(0, len(sp.Names)+sp.More-len(old.Names)-old.More)
		} else {
			for _, x := range sp.Names {
				if !contains(old.Names, x) {
					n.Names = append(n.Names, x)
				}
			}
		}
		if len(n.Names)+n.More > 0 && (s.Scopes[scope] || sp.added && !s.Since.IsZero()) {
			news = append(news, n)
		}
		if len(sp.Names)+sp.More == 0 {
			delete(s.Spots, sp.id())
		} else {
			s.Spots[sp.id()] = sp
		}
	}
	for _, x := range l.scopes {
		s.Scopes[x] = true
	}
	return news
}

// plainLook is one look at some files, or at all of them.
type plainLook struct {
	a      *App
	f      *store.File
	tr     *project.Trust
	find   *commitcheck.Finder
	since  time.Time
	spots  []plainSpot // every file that was read, also those without a key
	scopes []string
	known  map[string]plainSpot // what the last looks found, if known
}

func (l *plainLook) add(p plainSpot) {
	if p.FixCommand == "" && strings.HasPrefix(p.Fix, "ocluso ") { // the fix is a command
		p.FixCommand = p.Fix
	}
	l.spots = append(l.spots, p)
}

// sure reports whether a key that is possible for that reason is a sure one
// all the same: ocluso knows its value by a fingerprint.
func (l *plainLook) sure(possible, value string) bool {
	return possible == "" || knownValue(l.f, value)
}

func isFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// The user's own files, by place. The app watches them all; a look at one file
// of a place is a look at the whole place, except for history.
type plainPlace struct {
	id    string
	files func(home string) []string
	look  func(l *plainLook, home string, files []string)
}

var plainPlaces = []plainPlace{
	{"shell_files", func(home string) []string { return append(rcscan.StartFiles(home), rcscan.Files(home)...) }, (*plainLook).shellFiles},
	{"history", rcscan.HistoryFiles, (*plainLook).history},
	{"mcp", func(home string) (out []string) {
		for _, c := range setup.MCPConfigs(home) {
			out = append(out, c.Path)
		}
		return out
	}, (*plainLook).mcp},
	{"saved_commands", func(home string) []string {
		return []string{filepath.Join(home, ".claude", "settings.json"), filepath.Join(home, ".claude", "settings.local.json")}
	}, (*plainLook).savedCommands},
	{"kubernetes", func(home string) []string {
		if l := filepath.SplitList(os.Getenv("KUBECONFIG")); len(l) > 0 {
			return l
		}
		return []string{filepath.Join(home, ".kube", "config")}
	}, (*plainLook).kubernetes},
	{"aws", func(home string) []string {
		// The files that hold keys now: a new file in ~/.aws is found by the next full look.
		out := []string{awsConfigFile(home)}
		for _, s := range awsFiles(home) {
			if !s.dir && s.where != awsCredentials() {
				out = append(out, s.where)
			}
		}
		return out
	}, (*plainLook).aws},
	{"programs", func(home string) []string {
		out := []string{awsCredentials(), dockerFile(), terraformFile()}
		for _, t := range leftTools {
			out = append(out, leftFiles(t)...)
		}
		return out
	}, (*plainLook).programs},
	{"passwords", func(home string) (out []string) {
		for _, x := range ownFiles {
			if contains(passwordFiles, x.path) {
				out = append(out, filepath.Join(home, x.path))
			}
		}
		return out
	}, (*plainLook).passwords},
}

// passwordFiles are read by pattern alone: ocluso's own list of logins either
// doesn't have them, or would have to ask the program.
var passwordFiles = []string{".npmrc", ".git-credentials", ".netrc", ".config/gh/hosts.yml"}

func (l *plainLook) shellFiles(home string, _ []string) {
	by := map[string]*plainSpot{}
	for _, file := range rcscan.Files(home) {
		by[file] = &plainSpot{Place: "shell_files", File: file}
	}
	for _, x := range rcscan.Scan(home) {
		sp := by[x.File]
		switch {
		case sp == nil || x.Kind != "literal":
		case !l.sure(x.Possible, x.Value):
			sp.Possible++
		case !contains(sp.Names, x.Name):
			sp.Names = append(sp.Names, x.Name)
		}
	}
	for _, k := range looseKeys(home) {
		if sp := by[k.file]; sp != nil {
			sp.More++
		}
	}
	for _, file := range slices.Sorted(maps.Keys(by)) {
		l.add(*by[file])
	}
}

func (l *plainLook) history(_ string, files []string) {
	for _, file := range files {
		if !isFile(file) {
			continue
		}
		found := map[string]bool{}
		for _, line := range strings.Split(string(readPlain(file, 64<<20)), "\n") {
			for _, v := range l.find.Keys([]byte(line)) {
				found[v] = true
			}
		}
		l.add(plainSpot{Place: "history", File: file, More: len(found), Fix: typedFix(file)})
	}
}

func (l *plainLook) mcp(home string, _ []string) {
	for _, c := range setup.MCPConfigs(home) {
		l.mcpFile(c, "")
	}
}

func (l *plainLook) mcpFile(c setup.MCPConfig, scope string) {
	entries, err := setup.ListMCP(c)
	if err != nil || !isFile(c.Path) {
		return
	}
	sp := plainSpot{Place: "mcp", File: c.Path, scope: scope, added: l.added(c.Path, scope)}
	for _, e := range entries {
		for _, k := range e.Keys {
			if !l.sure(k.Possible, k.Value) {
				sp.Possible++
				continue
			}
			n := printable(firstNonEmpty(e.Name, wholeFile)) + ": " + printable(k.Name)
			if e.For != "" { // the same server for another project is another key
				n += " (" + printable(tilde(e.For)) + ")"
			}
			if !contains(sp.Names, n) {
				sp.Names = append(sp.Names, n)
			}
		}
	}
	l.add(sp)
}

func (l *plainLook) savedCommands(_ string, files []string) {
	for _, file := range files {
		l.savedFile(file, "")
	}
}

func (l *plainLook) savedFile(file, scope string) {
	src, err := readShown(file)
	if err != nil {
		return
	}
	cmds, err := savedKeys(src, l.find)
	if err != nil {
		return
	}
	found, maybe := map[string]bool{}, map[string]bool{}
	for _, c := range cmds {
		for i, v := range c.values {
			if l.sure(c.possible[i], v) {
				found[v] = true
			} else {
				maybe[v] = true
			}
		}
	}
	for v := range found {
		delete(maybe, v)
	}
	l.add(plainSpot{Place: "saved_commands", File: file, More: len(found), Possible: len(maybe), Fix: "ocluso cleanup", scope: scope, added: l.added(file, scope)})
}

func (l *plainLook) kubernetes(_ string, _ []string) {
	files := kubeFiles()
	users := l.a.kubeUsers(files)
	seen := map[string]bool{}
	for _, k := range files {
		sp := plainSpot{Place: "kubernetes", File: k.path, KubectlReads: ptr(true)}
		if othersCanRead(k.real) {
			sp.OthersCanRead, sp.KeepOut = true, "chmod 600 "+shellPath(k.path)
		}
		seen[sp.id()] = true
		if k.err != nil {
			// Without kubectl, or a file it can't read: its logins are
			// counted as report counts them, and as the copies below.
			found := map[string]bool{}
			for _, m := range kubePlain.FindAllStringSubmatch(k.text, -1) {
				found[m[1]] = true
			}
			if sp.More = len(found); sp.More > 0 {
				sp.Fix, sp.FixCommand = "kubectl is needed to move them. Install it, then: ocluso kube move", "ocluso kube move"
			}
			l.add(sp)
			continue
		}
		for _, u := range users {
			if u.f != k || len(u.plain) == 0 || localCluster(u.clusters) {
				continue
			}
			sp.Names = append(sp.Names, printable(u.User))
			if u.Status == "exposed" {
				sp.Fix = "ocluso kube move"
			}
		}
		l.add(sp)
	}
	// Copies kubectl does not use: named, never changed.
	for _, o := range l.a.kubeOthers(files, false) { // no kubectl: this runs in the background
		sp := plainSpot{Place: "kubernetes", File: o.File, Names: append([]string{}, o.Users...), KubectlReads: ptr(false),
			FixCommand: printable("rm " + anywhere(o.File))}
		sp.Fix = "If it is an old copy, delete it: " + sp.FixCommand
		if len(sp.Names) == 0 {
			sp.More = o.Logins
		}
		if o.OthersCanRead {
			sp.OthersCanRead, sp.KeepOut = true, "chmod 600 "+shellPath(o.File)
		}
		l.add(sp)
		seen[sp.id()] = true
	}
	// A file that is gone, or no longer holds a login, is forgotten: so that
	// Clean up doesn't keep what an earlier look found.
	for id, sp := range l.known {
		if sp.Place == "kubernetes" && !seen[id] {
			l.add(plainSpot{Place: sp.Place, File: sp.File})
		}
	}
}

// aws lists the files in ~/.aws other than credentials, whose profiles are
// the AWS login under programs: copies, and the temporary keys the AWS CLI
// caches, as report shows them.
func (l *plainLook) aws(home string, _ []string) {
	seen := map[string]bool{}
	for _, s := range awsFiles(home) {
		if s.where == awsCredentials() {
			continue
		}
		sp := plainSpot{Place: "aws", File: s.where, Names: s.names, Fix: awsFix(s), FixCommand: awsFixCommand(s)}
		if s.temporary {
			sp.Place = "aws_temporary"
		}
		if len(sp.Names) == 0 {
			sp.More = len(s.values)
		}
		if s.others {
			sp.OthersCanRead, sp.KeepOut = true, chmodFix(s)
		}
		l.add(sp)
		seen[sp.id()] = true
	}
	// A file whose keys are gone is forgotten, so that a new key there is news.
	for id, sp := range l.known {
		if (sp.Place == "aws" || sp.Place == "aws_temporary") && !seen[id] {
			l.add(plainSpot{Place: sp.Place, File: sp.File})
		}
	}
}

// localCluster: kind, minikube and the like make a login with each cluster,
// and it opens nothing but that.
func localCluster(cs []store.KubeCluster) bool {
	for _, c := range cs {
		u, err := url.Parse(c.Server)
		if err != nil {
			return false
		}
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback() && !ip.IsUnspecified()) {
			return false
		}
	}
	return len(cs) > 0
}

// programs are the logins other programs keep in a file.
func (l *plainLook) programs(_ string, _ []string) {
	tools := append([]string{loginAWS, loginDocker, loginTerraform}, leftTools...)
	by := map[string]*plainSpot{}
	for _, t := range tools {
		// A tool that has signed out is forgotten, so that the next login is news.
		by[t] = &plainSpot{Place: "programs", File: t}
	}
	for _, x := range l.a.findLogins(l.f, tools, false) {
		if x.State == "moved" || x.safe {
			continue
		}
		sp := by[x.Tool]
		sp.Names = append(sp.Names, printable(x.What))
		if x.State == "open" {
			sp.Fix = "ocluso logins move"
		}
	}
	for _, t := range tools {
		l.add(*by[t])
	}
}

func (l *plainLook) passwords(home string, _ []string) {
	for _, x := range ownFiles {
		file := filepath.Join(home, x.path)
		if !contains(passwordFiles, x.path) {
			continue
		}
		if !isFile(file) {
			// One that was deleted is forgotten, or Clean up would keep it.
			if sp := (plainSpot{Place: "passwords", File: file}); gone(file) && l.known[sp.id()].File != "" {
				l.add(sp)
			}
			continue
		}
		found := map[string]bool{}
		for _, m := range x.re.FindAllSubmatch(readPlain(file, 4<<20), -1) {
			found[string(m[1])] = true
		}
		sp := plainSpot{Place: "passwords", File: file, More: len(found)}
		if x.path == ".npmrc" || x.path == ".config/gh/hosts.yml" {
			sp.Fix = "ocluso logins move"
		}
		l.add(sp)
	}
}

// --- projects ------------------------------------------------------------------

// plainPattern matches the project files worth a look, for the app, which hears
// of every file that changes. projectFile below decides.
const plainPattern = `/(\.env[^/]*|[^/]*\.tfvars|\.npmrc|\.yarnrc\.yml|(docker-)?compose[^/]*\.ya?ml|\.claude/settings(\.local)?\.json|\.mcp\.json|(\.[a-z]+/)(mcp/)?(mcp|mcp_config|mcp_config\.local|settings|config)\.(json|jsonc|toml)|opencode\.jsonc?)$`

var plainRe = regexp.MustCompile(plainPattern)

const plainFolders = 60

// plainProjects are the project folders ocluso and Claude Code know, the one
// used last first. Never one where macOS would ask the user for permission, and
// no temporary ones, which agents make and leave all the time.
func plainProjects(home string) []string {
	last := map[string]time.Time{}
	_ = audit.Each(func(e audit.Entry) {
		if filepath.IsAbs(e.Cwd) && e.Time.After(last[e.Cwd]) {
			last[e.Cwd] = e.Time
		}
	})
	if tr, err := project.LoadTrust(config.TrustedProjects()); err == nil {
		for path := range tr.EnvFiles {
			last[filepath.Dir(path)] = last[filepath.Dir(path)]
		}
	}
	for _, d := range setup.ClaudeFolders(home) {
		last[d] = last[d]
	}
	roots := map[string]time.Time{}
	for d, at := range last {
		if asksFirst(home, d) || scratchDir(d) || gone(d) {
			continue
		}
		r := envRoot(d)
		if r == physical(home) || r == "/" || asksFirst(home, r) {
			continue
		}
		if old, ok := roots[r]; !ok || at.After(old) {
			roots[r] = at
		}
	}
	out := slices.Sorted(maps.Keys(roots))
	slices.SortStableFunc(out, func(x, y string) int { return roots[y].Compare(roots[x]) })
	return out[:min(len(out), plainFolders)]
}

// added reports whether a project's file was written since the first look, and
// not by a git checkout. In a folder that is new to us, only that is news.
func (l *plainLook) added(file, scope string) bool {
	fi, err := os.Stat(file)
	return scope != "" && err == nil && fi.ModTime().After(l.since) && !gitTracked(file)
}

func (l *plainLook) project(dir string) {
	for _, file := range append(envFilesListed(dir), envFilesBelow(dir)...) {
		l.envFile(file, dir)
	}
	for _, file := range append(configFilesAt(dir), below(dir, configFilesAt)...) {
		l.configFile(file, dir)
	}
	for _, c := range setup.ProjectMCPConfigs(dir) {
		l.mcpFile(c, dir)
	}
	for _, name := range []string{"settings.json", "settings.local.json"} {
		l.savedFile(filepath.Join(dir, ".claude", name), dir)
	}
	l.scopes = append(l.scopes, dir)
}

// projectFile looks at one file that changed in the project at dir.
func (l *plainLook) projectFile(file, dir string) {
	for _, c := range setup.ProjectMCPConfigs(dir) {
		if c.Path == file {
			l.mcpFile(c, dir)
			return
		}
	}
	if in := filepath.Dir(file); in == filepath.Join(dir, ".claude") {
		l.savedFile(file, dir)
		return
	} else if !inProject(in, dir) {
		return
	}
	in := filepath.Dir(file)
	if contains(envFilesListed(in), file) {
		l.envFile(file, dir)
	} else if contains(configFilesAt(in), file) {
		l.configFile(file, dir)
	}
}

// inProject holds in to what below would have found: not a package that was
// installed, a build, or another repository inside this one.
func inProject(in, dir string) bool {
	rel, err := filepath.Rel(dir, in)
	if err != nil || strings.HasPrefix(rel, "..") {
		return false
	}
	if rel == "." {
		return true
	}
	parts := strings.Split(rel, string(filepath.Separator))
	return len(parts) <= 5 && !slices.ContainsFunc(parts, skipDirRe.MatchString) && envRoot(in) == dir
}

func (l *plainLook) envFile(file, dir string) {
	v, err := l.a.viewDotenv(l.f, l.tr, file)
	if err != nil || v.file == nil {
		return
	}
	sp := plainSpot{Place: "env_files", File: v.File, scope: dir, added: l.added(file, dir)}
	for _, x := range v.Plain {
		switch {
		case x.Reason != "":
		case x.Possible != "":
			sp.Possible++
		case !contains(sp.Names, x.Var):
			sp.Names = append(sp.Names, x.Var)
		}
	}
	sp.Fix = "ocluso convert " + anywhere(v.File)
	l.add(sp)
}

// anywhere spells a path for a command that may be typed in any folder.
func anywhere(path string) string {
	if t := tilde(path); regexp.MustCompile(`^~?[A-Za-z0-9_./-]+$`).MatchString(t) {
		return t
	}
	return shellQuote(path)
}

func (l *plainLook) configFile(file, dir string) {
	doc, err := l.a.loadConfig(file)
	if err != nil || l.tr == nil {
		return
	}
	// With no stored values to compare with, nothing can ask the user anything.
	cc := l.a.planConfig(l.f, l.tr, &convertStore{a: l.a, names: map[string]string{}, planned: map[string]bool{}}, doc, nil, map[string]bool{})
	if cc.Error != "" {
		return
	}
	sp := plainSpot{Place: "config_files", File: doc.path, Fix: "ocluso convert " + anywhere(doc.path), scope: dir, added: l.added(file, dir)}
	for _, c := range cc.Changes {
		switch {
		case c.plain == "":
		case c.possible != "":
			sp.Possible++
		case !contains(sp.Names, c.Var):
			sp.Names = append(sp.Names, c.Var)
		}
	}
	l.add(sp)
}

// --- the commands ----------------------------------------------------------------

type plainWatch struct {
	Files   []string `json:"files"`   // these, also while they don't exist
	Folders []string `json:"folders"` // and what matches pattern in these
	Pattern string   `json:"pattern"`
}

// cmdPlain answers the app. It asks the user nothing and reads no stored key.
func (a *App) cmdPlain(in []string) error {
	if err := a.refuseAgent("the list of keys in plain text"); err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	defer a.background()()
	home, s := config.Home(), loadPlain()
	tr, _ := project.LoadTrust(config.TrustedProjects())
	l := &plainLook{a: a, f: f, tr: tr, find: commitcheck.NewFinder(nil), since: s.Since, known: s.Spots}
	var watch *plainWatch
	if len(in) == 0 {
		watch = &plainWatch{Files: []string{}, Folders: append([]string{}, plainProjects(home)...), Pattern: plainPattern}
		for _, p := range plainPlaces {
			files := p.files(home)
			for _, x := range files {
				if !contains(watch.Files, x) {
					watch.Files = append(watch.Files, x)
				}
			}
			p.look(l, home, files)
			l.scopes = append(l.scopes, p.id)
		}
		for _, d := range watch.Folders {
			l.project(d)
		}
	} else {
		a.plainChanged(l, s, home, in)
	}
	news := s.learn(l)
	if s.Since.IsZero() {
		s.Since = a.Now().UTC()
	}
	if err := s.save(); err != nil {
		return err
	}
	// What the app has no other way to know about, for its Clean up page.
	others := []plainSpot{}
	for _, id := range slices.Sorted(maps.Keys(s.Spots)) {
		if sp := s.Spots[id]; contains([]string{"history", "kubernetes", "aws", "aws_temporary", "config_files", "saved_commands"}, sp.Place) || sp.Place == "passwords" && sp.Fix == "" {
			if len(in) == 0 && !isFile(sp.File) {
				continue
			}
			others = append(others, sp)
		}
	}
	return json.NewEncoder(a.Stdout).Encode(map[string]any{"new": append([]plainSpot{}, news...), "others": others, "watch": watch})
}

// plainChanged looks at the files that changed, and at nothing else. A project
// that was never looked at waits for the next full look.
func (a *App) plainChanged(l *plainLook, s *plainState, home string, changed []string) {
	done := map[string]bool{}
	for _, file := range changed {
		file = filepath.Join(physical(filepath.Dir(file)), filepath.Base(file))
		if done[file] {
			continue
		}
		done[file] = true
		own := false
		for _, p := range plainPlaces {
			for _, x := range p.files(home) {
				if filepath.Join(physical(filepath.Dir(x)), filepath.Base(x)) != file && physical(x) != file {
					continue
				}
				own = true
				if p.id == "history" {
					p.look(l, home, []string{file})
				} else if !done[p.id] {
					done[p.id] = true
					p.look(l, home, p.files(home))
				}
				break
			}
		}
		if own || !plainRe.MatchString(file) {
			continue
		}
		best := ""
		for d := range s.Scopes {
			if filepath.IsAbs(d) && strings.HasPrefix(file, d+"/") && len(d) > len(best) {
				best = d
			}
		}
		if best != "" {
			l.projectFile(file, best)
		}
	}
}

// cmdPlainEnv is asked by an open terminal, at its prompt, about variables that
// were exported there since the last one. It reads its own environment.
func (a *App) cmdPlainEnv(names []string) error {
	if a.Agent || os.Getenv("OCLUSO_NO_ENV_NOTE") != "" {
		return nil
	}
	f, err := a.load()
	if err != nil {
		return nil // a prompt is no place for this
	}
	// The rules for .env files know more kinds of key, and placeholders.
	c := newClassifier(f, &dotenv.File{}, nil)
	temporary := os.Getenv("AWS_SESSION_TOKEN")+os.Getenv("AWS_SECURITY_TOKEN") != ""
	var found []string
	for _, n := range names {
		if temporary && strings.HasPrefix(n, "AWS_") { // these end by themselves
			continue
		}
		c.times[n] = 1
		v := os.Getenv(n)
		e := dotenv.Entry{Var: n, Value: v}
		// Only a sure key: a name alone is no reason to speak up at every prompt.
		kind, _ := c.look(e)
		why, secret := rcscan.Key(n, v)
		if kind == plainKey && c.possible(e) == "" || secret && (why == "" || knownValue(f, v)) {
			found = append(found, n)
		}
	}
	if len(found) == 0 {
		return nil
	}
	var add []string
	for _, n := range found {
		if f.ByEnv(n) == nil {
			add = append(add, "ocluso add "+n+" --from-env")
		}
	}
	it := "it"
	if len(found) > 1 {
		it = "them"
	}
	msg := fmt.Sprintf("ocluso: $%s is in plain text in this terminal. Every program you start here gets %s.\n", strings.Join(found, ", $"), it)
	if len(found) > 1 {
		msg = strings.Replace(msg, " is in plain", " are in plain", 1)
	}
	a.eprintf("%s  Keep %s in ocluso instead: %s\n", msg, it, strings.Join(append(add, "unset "+strings.Join(found, " ")), " && "))
	return nil
}
