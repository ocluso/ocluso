package cli

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/DeeAjayi/ocluso/internal/config"
	"github.com/DeeAjayi/ocluso/internal/rcscan"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// mcpStart is how an MCP server starts through ocluso.
type mcpStart struct {
	ok     bool
	self   bool     // ocluso's own MCP server
	hand   bool     // `ocluso run`, written by hand
	argv   []string // the server's own command
	tokens []string // stored tokens it gets
	why    string   // what is wrong, if not ok
	fix    string
}

// startOf checks that a server really gets its keys from ocluso: the program
// is there, every token is stored, and mcp-run would agree to start it.
func startOf(f *store.File, e setup.MCPEntry) mcpStart {
	bad := func(why, fix string) mcpStart { return mcpStart{why: why, fix: fix} }
	if e.Bin == "" {
		return bad("", "")
	}
	bin, err := exec.LookPath(e.Bin)
	if err != nil || e.Bin != "ocluso" && !filepath.IsAbs(e.Bin) {
		return bad("the ocluso program it starts with isn't there any more; ocluso doctor says how to fix it", "")
	}
	if e.Folder != "" { // a project can bring its own program called ocluso
		self, _ := selfPath()
		if physical(bin) != physical(self) {
			return bad("it starts a program called ocluso that isn't this one", "")
		}
	}
	if len(e.Args) == 0 {
		return bad("ocluso is started without saying what to do", "")
	}
	switch e.Args[0] {
	case "mcp":
		if setup.IsOclusoMCP(e) {
			return mcpStart{ok: true, self: true}
		}
		return bad("ocluso's own server, but it is switched off or has something added", "")
	case "mcp-run":
		p, err := parse(e.Args[1:], []spec{{"home", "", kString}}, true)
		if err != nil || len(p.after) == 0 {
			return bad("the way it starts through ocluso is not complete", "")
		}
		if h := p.str("home"); h != "" && physical(h) != physical(config.Dir()) {
			return bad("it uses another ocluso folder than this one", "")
		}
		l := store.MCPLaunch{Argv: p.after, Env: e.Env}
		names := placeholders(l)
		allowed := len(names) == 0 || allowedMCP(f, l.Argv, l.Env)
		if !allowed && e.Folder != "" { // no ready-made command: that would invite a hasty yes
			return bad("this project's file asks for your keys to start a program you haven't approved; read it before you run `ocluso mcp-keys approve`", "")
		}
		for _, n := range names {
			if t := f.Get(n); t == nil || t.AWSProfile != "" {
				return bad("it needs "+displayName(n)+", which is not stored", "ocluso add "+displayName(n))
			}
		}
		if !allowed {
			fix := "ocluso mcp-keys approve"
			if !contains(setup.MCPFiles(config.Home()), e.Path) {
				fix += " --file " + shellQuote(e.Path)
			}
			return bad("you haven't approved it the way it is now, so ocluso won't start it", fix)
		}
		return mcpStart{ok: true, argv: p.after, tokens: names}
	case "run":
		p, err := parse(e.Args[1:], []spec{{"token", "t", kMulti}, {"env", "e", kMulti}, {"pty", "", kString}, {"no-project", "", kBool}}, true)
		if err != nil || len(p.after) == 0 || !contains(e.Args, "--") {
			return bad("ocluso can't tell which tokens it gets", "")
		}
		names := append([]string{}, p.multi("token")...)
		for _, m := range p.multi("env") {
			_, n, _ := strings.Cut(m, "=")
			names = append(names, n)
		}
		if len(names) == 0 {
			return bad("it doesn't name its tokens; add -t NAME before the --", "")
		}
		set := map[string]bool{}
		for _, n := range names {
			t := findToken(f, n)
			if t == nil {
				return bad("it names a token that is not stored; see the names with `ocluso list`", "") // n could be a pasted key
			}
			set[t.Name] = true
		}
		return mcpStart{ok: true, hand: true, argv: p.after, tokens: keys(set)}
	}
	return bad("ocluso is started in a way that gives it no key", "")
}

type mcpView struct {
	Server string   `json:"server"`
	App    string   `json:"app"`
	File   string   `json:"file"`
	Folder string   `json:"folder,omitempty"` // the project it belongs to
	Status string   `json:"status"`           // protected | exposed | no_key | check
	Keys   []string `json:"keys"`             // where the keys are in the file: names, never values
	Tokens []string `json:"tokens"`
	Reason string   `json:"reason"`
	InGit  bool     `json:"in_git"`
	Fix    string   `json:"fix"`
	// The package its command downloads at start, if it does.
	Package *pkgView `json:"package,omitempty"`
}

const wholeFile = "(whole file)"

var simpleArg = regexp.MustCompile(`^[A-Za-z0-9_@.:/+][A-Za-z0-9_@.:/+-]*$`)

// moveCommand is the command that moves the keys of one server.
func moveCommand(e setup.MCPEntry) string {
	cmd, cd := "ocluso mcp-keys move", ""
	if simpleArg.MatchString(e.Name) && e.Name != "" {
		cmd += " " + e.Name
	} else if printable(e.Name) == e.Name && e.Name != "" && !strings.HasPrefix(e.Name, "-") {
		cmd += " " + shellQuote(e.Name)
	}
	if contains(setup.MCPFiles(config.Home()), e.Path) && strings.Count(cmd, " ") > 2 {
		return cmd
	}
	file := e.Path
	if strings.Contains(file, ",") { // --file takes a list
		cd, file = "cd "+shellQuote(filepath.Dir(file))+" && ", filepath.Base(file)
	}
	if !simpleArg.MatchString(file) {
		file = shellQuote(file)
	}
	return cd + cmd + " --file " + file
}

// judge decides what to say about one server. "protected" needs proof:
// anything left open makes it "check".
func judge(f *store.File, e setup.MCPEntry) mcpView {
	v := mcpView{Server: e.Name, App: e.App, File: e.Path, Folder: firstNonEmpty(e.For, e.Folder), Status: "check", Keys: []string{}, Tokens: []string{}, Package: packageOf(e)}
	if v.Server == "" {
		v.Server = wholeFile
	}
	s := startOf(f, e)
	if s.ok {
		v.Tokens = append(v.Tokens, s.tokens...)
	}
	if len(e.Keys) > 0 {
		v.Status = "exposed"
		for _, k := range e.Keys {
			if !contains(v.Keys, k.Name) {
				v.Keys = append(v.Keys, k.Name)
			}
			if t, at := f.Retired(k.Value); t != nil && e.Move {
				e.Move = false
				e.Why = fmt.Sprintf("holds an old value of %s, replaced on %s. Put the right key in the file, then move it", t.Name, at.Local().Format("2 Jan 2006"))
			}
		}
		v.Reason = e.Why
		if e.Move {
			v.Fix = moveCommand(e)
		} else if strings.HasSuffix(e.Path, ".toml") && !e.Remote {
			v.Reason = "ocluso can't change Codex's settings. Store the key with `ocluso add NAME`, delete it from the file, and start the server with: ocluso run -t NAME -- COMMAND"
		}
		return v
	}
	switch {
	case s.why != "":
		v.Reason, v.Fix = s.why, s.fix
	case len(e.Doubts) > 0:
		v.Reason = strings.Join(e.Doubts[:min(len(e.Doubts), 3)], "; ")
	case len(e.Placeholders) > 0 && (!s.ok || s.hand):
		v.Reason = "it has an ocluso placeholder but doesn't start through `ocluso mcp-run`, so it can't work"
	case s.hand && e.Folder != "":
		v.Reason = "this project's file starts a program with your " + strings.Join(s.tokens, ", ") + "; make sure you trust the project"
	case len(s.tokens) > 0 && unpinnedReason(s.argv) != "":
		// Approved by its command line, which doesn't say which code runs.
		v.Reason, v.Fix = unpinnedReason(s.argv), "ocluso mcp-keys approve"
		if !contains(setup.MCPFiles(config.Home()), e.Path) {
			v.Fix += " --file " + shellQuote(e.Path)
		}
	case len(s.tokens) > 0:
		v.Status = "protected"
	default:
		v.Status, v.Reason = "no_key", e.Note
	}
	return v
}

// mcpServers judges every server in the user's own settings and in the
// project folders ocluso or Claude Code already knows. It never searches.
func (a *App) mcpServers(f *store.File) []mcpView {
	u, err := a.findUses(f)
	if err != nil {
		a.eprintf("ocluso: warning: some project folders may be left out: %v\n", err)
	}
	for _, d := range append(setup.ClaudeFolders(config.Home()), ".") {
		if d == "." {
			d = physical(d)
		}
		if !gone(d) {
			u.folders[u.roots.of(d)] = true
		}
	}
	configs := setup.MCPConfigs(config.Home())
	for _, d := range keys(u.folders) {
		if d != "" && d != physical(config.Home()) {
			configs = append(configs, setup.ProjectMCPConfigs(d)...)
		}
	}
	out, seen := []mcpView{}, map[string]bool{}
	for _, c := range configs {
		real := physical(c.Path)
		if c.Folder != "" { // a link in one project must not hide another project's file
			real = filepath.Join(physical(filepath.Dir(c.Path)), filepath.Base(c.Path))
		}
		if seen[real] {
			continue
		}
		seen[real] = true
		entries, err := setup.ListMCP(c)
		if err != nil {
			entries = []setup.MCPEntry{{MCPConfig: c, Doubts: []string{"the file could not be checked: " + err.Error()}}}
		}
		git := len(entries) > 0 && rcscan.InGitRepo(c.Path)
		for _, e := range entries {
			if startOf(f, e).self {
				continue // listed with the tools
			}
			v := judge(f, e)
			v.InGit = git
			out = append(out, v)
		}
	}
	rank := map[string]int{"exposed": 0, "check": 1, "protected": 2, "no_key": 3}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Status] < rank[out[j].Status] })
	return out
}

// cmdIntegrations answers "what is connected, and what is still missing?"
func (a *App) cmdIntegrations(in []string) error {
	p, err := parse(in, []spec{{"json", "", kBool}}, false)
	if err != nil {
		return err
	}
	if len(p.pos) > 0 {
		return usagef("usage: ocluso integrations [--json]")
	}
	none, _ := parse(nil, setupSpecs, false)
	o, err := a.setupOptions(none)
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	tools := markHooksOff(setup.Tools(o))
	servers := a.mcpServers(f)
	if a.Agent { // a project's file can name a server anything, and this goes into an agent's context
		for i := range servers {
			if servers[i].Server != wholeFile {
				servers[i].Server = displayName(servers[i].Server)
			}
			if servers[i].Fix != "" && servers[i].Server[0] == '"' {
				servers[i].Fix = "ocluso mcp-keys"
			}
		}
	}
	if p.has("json") {
		enc := json.NewEncoder(a.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"tools": tools, "mcp_servers": servers})
	}
	a.printIntegrations(tools, servers)
	return nil
}

func (a *App) printIntegrations(tools []setup.Tool, servers []mcpView) {
	by := map[string][]setup.Tool{}
	for _, t := range tools {
		if t.ID == "shell" && t.Note == setup.LeftOutNote { // the user's choice: not something missing
			by["left"] = append(by["left"], t)
			continue
		}
		by[t.Status] = append(by[t.Status], t)
	}
	n := map[string]int{}
	for _, s := range servers {
		n[s.Status]++
	}
	a.printf("Tools:        %d added, %d partly added, %d missing\n", len(by["connected"]), len(by["partial"]), len(by["missing"]))
	a.printf("MCP servers:  %d protected, %d with a key in plain text, %d to look at, %d without a key\n", n["protected"], n["exposed"], n["check"], n["no_key"])

	a.printf("\nTOOLS\n")
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 3, ' ', 0)
	setupFor := []string{}
	for _, g := range [][2]string{{"connected", "added"}, {"partial", "PARTLY"}, {"missing", "MISSING"}} {
		for _, t := range by[g[0]] {
			var have, lack []string
			for _, x := range t.Parts {
				if x.OK {
					have = append(have, x.Name)
				} else {
					lack = append(lack, x.Name)
				}
			}
			what := strings.Join(have, ", ")
			if g[0] == "missing" {
				what = "needs " + strings.Join(lack, ", ")
			} else if g[0] == "partial" {
				what = "has " + what + "; still missing: " + strings.Join(lack, ", ")
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", g[1], t.Name, what)
			if t.Automatic && t.Fix != "" {
				setupFor = append(setupFor, t.Name)
			}
		}
	}
	for _, t := range by["left"] {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", "left out", t.Name, "your choice; to connect it: "+t.Fix)
	}
	tw.Flush()
	var absent []string
	for _, t := range by["not_installed"] {
		absent = append(absent, t.Name)
	}
	if len(absent) > 0 {
		a.printf("  Not on this computer: %s\n", strings.Join(absent, ", "))
	}
	if len(setupFor) > 0 {
		a.printf("\n  To add %s:\n    ocluso setup\n", strings.Join(setupFor, ", "))
	}
	var noShell []string // one note for all of them
	for _, t := range tools {
		if len(by["left"]) > 0 && setup.UsesShell(t.ID) && t.Status != "not_installed" {
			noShell = append(noShell, t.Name)
		}
		if t.Note != "" && t.Note != setup.NoShellNote && t.Note != setup.LeftOutNote { // the shell's own line says it
			a.printf("\n  %s: %s\n", t.Name, t.Note)
		}
	}
	if len(noShell) > 0 {
		a.printf("\n  %s: %s\n", andList(noShell), setup.NoShellNote)
	}

	a.printf("\n  Any other AI app: ocluso mcp add\n\nMCP SERVERS\n")
	if len(servers) == 0 {
		a.printf("  None found.\n")
	}
	heads := map[string]string{"exposed": "KEY IN PLAIN TEXT", "check": "NEEDS A LOOK", "protected": "Protected: the key is in ocluso", "no_key": "No key found"}
	last, git := "", false
	for _, s := range servers {
		if s.Status != last {
			last = s.Status
			a.printf("  %s\n", heads[last])
		}
		name := s.Server
		if name != wholeFile {
			name = displayName(name)
		}
		where := s.App + ", " + folderLabel(s.File)
		if s.Folder != "" && !strings.HasPrefix(s.File, s.Folder+"/") {
			where += " for " + folderLabel(s.Folder)
		}
		what := strings.Join(append(append([]string{}, s.Keys...), s.Tokens...), ", ")
		a.printf("    %-20s %s\n", name, strings.TrimSuffix(where+"   "+what, "   "))
		if s.Reason != "" && s.Status != "no_key" {
			a.printf("    %-20s %s\n", "", s.Reason)
		}
		if s.Fix != "" {
			a.printf("    %-20s fix: %s\n", "", s.Fix)
		}
		git = git || s.InGit && s.Status == "exposed"
	}
	if git {
		a.printf("\n  Some of these files are in a git repository, so the key may be in its history too: replace it at its provider.\n")
	}
	a.printf("\n  Looked in each app's own settings and in project folders ocluso or Claude Code has been used in.\n  Another file: ocluso mcp-keys --file FILE\n")
}
